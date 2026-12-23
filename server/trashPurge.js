// Hmelj — "empty the Trash of anything that has been in it for N days".
//
// The setting is one number on the account (accounts.js#trashPurgeDays, next
// to autoArchiveDays, 0 = off — and off is the default: permanently deleting
// mail must be something a person chose, per account).
//
// ── "In the Trash for N days", not "older than N days" ──────────────────────
// IMAP cannot answer "when did this message arrive in the Trash?": a move or
// copy keeps the message's INTERNALDATE, so a five-year-old message deleted
// this morning looks five years old in the Trash. Purging by that date would
// destroy, on the very next sweep, mail somebody threw away by mistake an hour
// ago — the one thing a Trash folder exists to prevent.
//
// So Hmelj keeps its own record: the first time a sweep SEES a UID in the
// Trash, it notes the time; once that note is N days old, the message goes.
// Consequences, all deliberate:
//   - The clock starts when Hmelj first notices a message, so it is "at least
//     N days" — up to one sweep interval more, never less.
//   - Turning the setting on starts every message already in the Trash at
//     day 0. Nothing is deleted on the first day, whatever its age.
//   - UIDVALIDITY changing (the server renumbered the folder) or the Trash
//     folder being re-mapped throws the record away and starts again at day 0,
//     for the same reason: never delete on a guess.
//
// IMAP accounts only. Exchange, Microsoft 365 and JMAP servers have their own
// retention for Deleted Items, and their message ids are not IMAP UIDs.
//
// Shape copied from server/autoArchive.js: one slow loop, not a timer per
// account, so a restart rebuilds everything from disk.
import { listUsers, userKey, runAsAccount, runAsUser } from './session.js';
import * as accountsStore from './accounts.js';
import { store } from './store.js';
import * as imap from './mailClient.js';
import * as cache from './cache.js';
import * as sync from './sync.js';
import { config } from './config.js';
import * as userLog from './userLog.js';
import { log } from './log.js';

const tlog = log.scope('trash-purge');

const TICK_MS = 60 * 60e3;   // hourly: also how precisely "first seen" is known
const DAY_MS = 24 * 60 * 60e3;
const FIRST_RUN_MS = 90e3;   // after auto-archive's first pass, not with it
const BATCH = 200;

let timer = null;
let started = false;
let running = false;

/**
 * The bookkeeping, with no IMAP in it.
 *
 * @param prev      what was recorded last time: { folder, validity, seen: {uid: ms} } or null
 * @param snapshot  what the Trash holds now: { folder, validity, uids: number[] }
 * @param now       ms
 * @param days      the setting, > 0
 * @returns { next, due } — the record to save, and the UIDs old enough to delete
 */
export function plan(prev, snapshot, now, days) {
  const same = prev && prev.folder === snapshot.folder && String(prev.validity) === String(snapshot.validity);
  const before = same ? prev.seen || {} : {};
  const seen = {};
  const due = [];
  const limit = days * DAY_MS;
  for (const uid of snapshot.uids) {
    const first = Number(before[uid]) || now;
    if (now - first >= limit) due.push(uid);
    else seen[uid] = first;
  }
  // UIDs that are no longer in the folder (restored, or deleted by hand) are
  // simply not carried over; the ones about to be purged aren't either.
  return { next: { folder: snapshot.folder, validity: String(snapshot.validity), seen }, due };
}

/** Will this account's Trash setting ever do anything — and is the folder it
 *  names one that can safely be emptied? Guards against a mis-mapped Trash:
 *  pointing "Trash" at the Inbox or at Sent must never turn into deleting it. */
export function purgeableTrash(account) {
  const t = account?.trashFolder;
  if (!t || /^inbox$/i.test(t)) return null;
  const others = [account.sentFolder, account.draftsFolder, account.archiveFolder,
    account.junkFolder, account.snoozeFolder].filter(Boolean);
  if (others.includes(t)) return null;
  return t;
}

/** One account. Returns how many messages were deleted. */
async function sweepAccount(user, uKey, account) {
  const days = Number(account.trashPurgeDays) || 0;
  if (days <= 0 || account.disabled) return 0;
  const folder = purgeableTrash(account);
  if (!folder) {
    tlog.debug(`${account.label}: no usable Trash folder — skipping`);
    return 0;
  }

  let deleted = 0;
  await runAsAccount(user, account.id, async () => {
    if (!imap.supportsTrashPurge()) return;
    const snapshot = { folder, ...(await imap.trashSnapshot(folder)) };
    const records = store.getTrashPurgeSeenFor(uKey);
    const { next, due } = plan(records[account.id], snapshot, Date.now(), days);

    for (let i = 0; i < due.length; i += BATCH) {
      const chunk = due.slice(i, i + BATCH);
      await imap.purgeMessages(folder, chunk);
      deleted += chunk.length;
      if (config.cacheEnabled) {
        sync.noteLocalWrite(uKey, account.id, folder);
        cache.adjustFolderCounts(uKey, account.id, folder, cache.removeMessages(uKey, account.id, folder, chunk));
      }
    }
    // Saved after the deletes: a sweep that dies half way leaves the purged
    // UIDs out of the folder (so they drop out next time) and the rest still
    // recorded with their original first-seen time.
    store.saveTrashPurgeSeenFor(uKey, { ...store.getTrashPurgeSeenFor(uKey), [account.id]: next });
  }, { purpose: 'sync' });

  if (deleted) {
    userLog.record(uKey, {
      level: 'info',
      category: 'trash',
      message: `Permanently deleted ${deleted} message(s) that had been in the Trash for ${days} days`,
      detail: `From "${folder}" in ${account.label}.`,
      accountId: account.id,
      accountLabel: account.label,
    });
    tlog.info(`${account.label}: purged ${deleted} message(s) after ${days} days in ${folder}`);
  }
  return deleted;
}

async function pass() {
  if (running) return;
  running = true;
  try {
    for (const u of listUsers().filter((x) => !x.disabled)) {
      const uKey = userKey(u.username);
      const user = { id: u.id, username: u.username };
      let owned;
      try {
        // Owned accounts only: a shared mailbox's Trash is its owner's to empty.
        owned = await runAsUser(user, () => accountsStore.listOwnedAccounts());
      } catch (e) {
        tlog.warn(`Could not list accounts for ${u.username}:`, e.message);
        continue;
      }
      for (const account of owned) {
        try { await sweepAccount(user, uKey, account); }
        catch (e) { tlog.warn(`${account.label}: trash purge failed:`, e.message); }
      }
    }
  } finally {
    running = false;
  }
}

export function start() {
  if (started) return;
  started = true;
  tlog.info('Trash purge runner started');
  timer = setTimeout(function loop() {
    pass().finally(() => { if (started) timer = setTimeout(loop, TICK_MS); });
  }, FIRST_RUN_MS);
  timer.unref?.();
}

export function stop() {
  started = false;
  clearTimeout(timer);
}

export const __test = { sweepAccount, pass };
