// "Delete from the Trash after N days" (server/trashPurge.js) — the decisions.
//
// This deletes mail for good, so what is pinned here is everything that could
// make it delete the wrong thing or too early: a message's own (old) date
// leaking into the clock, a renumbered folder, a re-mapped Trash, a Trash
// mapped onto the Inbox. The IMAP calls themselves are one search and one
// expunge per batch.
//
//   node test/trash-purge-test.mjs
import { plan, purgeableTrash } from '../server/trashPurge.js';

let pass = 0, fail = 0;
const ok = (c, m, e = '') => { if (c) { pass++; console.log('  ✓ ' + m); } else { fail++; console.log('  ✗ ' + m + (e ? ' — ' + e : '')); } };
const eq = (a, b, m) => ok(JSON.stringify(a) === JSON.stringify(b), m, `got ${JSON.stringify(a)}`);
const DAY = 86400e3;
const T0 = Date.UTC(2026, 0, 1);

console.log('the clock starts when Hmelj first sees a message in the Trash');
{
  const snap = { folder: 'INBOX.Trash', validity: '7', uids: [1, 2, 3] };
  const r = plan(null, snap, T0, 30);
  eq(r.due, [], 'turning it on deletes nothing, however old the mail in the Trash already is');
  eq(Object.keys(r.next.seen).map(Number), [1, 2, 3], 'every message is recorded at day 0');

  const r2 = plan(r.next, { ...snap, uids: [1, 2, 3, 4] }, T0 + 29 * DAY, 30);
  eq(r2.due, [], 'nothing goes before the full 30 days');
  ok(r2.next.seen[4] === T0 + 29 * DAY, 'a message deleted later gets its own start date');

  const r3 = plan(r2.next, { ...snap, uids: [1, 2, 3, 4] }, T0 + 30 * DAY, 30);
  eq(r3.due, [1, 2, 3], 'after 30 days the first three go');
  eq(Object.keys(r3.next.seen).map(Number), [4], 'and the newer one stays, with its own clock');

  const r4 = plan(r3.next, { ...snap, uids: [4] }, T0 + 59 * DAY, 30);
  eq(r4.due, [4], 'until its own 30 days are up');
}

console.log('\nwhat resets the clock instead of guessing');
{
  const old = { folder: 'INBOX.Trash', validity: '7', seen: { 1: T0, 2: T0 } };
  eq(plan(old, { folder: 'INBOX.Trash', validity: '8', uids: [1, 2] }, T0 + 90 * DAY, 30).due, [],
    'a new UIDVALIDITY (the server renumbered the folder): UID 1 may be a different message now');
  eq(plan(old, { folder: 'INBOX.INBOX.Trash', validity: '7', uids: [1, 2] }, T0 + 90 * DAY, 30).due, [],
    'the Trash re-mapped to another folder');
  const r = plan(old, { folder: 'INBOX.Trash', validity: '7', uids: [2] }, T0 + 5 * DAY, 30);
  eq(Object.keys(r.next.seen).map(Number), [2], 'a message restored from the Trash is forgotten…');
  eq(plan(r.next, { folder: 'INBOX.Trash', validity: '7', uids: [2, 1] }, T0 + 31 * DAY, 30).due, [2],
    '…so if it is deleted again, it starts over rather than going at once');
}

console.log('\nwhich folder may be emptied');
{
  const acc = { trashFolder: 'INBOX.Trash', sentFolder: 'INBOX.Sent', draftsFolder: 'INBOX.Drafts', archiveFolder: 'INBOX.Archives', junkFolder: '', snoozeFolder: '' };
  eq(purgeableTrash(acc), 'INBOX.Trash', 'the account\'s Trash');
  eq(purgeableTrash({ ...acc, trashFolder: 'INBOX' }), null, 'never the Inbox, even if Trash is mapped onto it');
  eq(purgeableTrash({ ...acc, trashFolder: 'inbox' }), null, 'whatever its case');
  eq(purgeableTrash({ ...acc, trashFolder: 'INBOX.Sent' }), null, 'never a folder that is also Sent, Drafts, Archive…');
  eq(purgeableTrash({ ...acc, trashFolder: '' }), null, 'nothing when no Trash is set');
}

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
