// sync-collection paging (server/dav/sync.js).
//
// Google answers a sync-collection in pages of about 250 items and marks a cut
// with "507 Insufficient Storage" on the collection itself (RFC 6578 §3.6).
// Reading only the first page — and trusting it as the whole collection — left
// big calendars and address books silently holding their first 250 items, and
// the matching ctag kept every later poll from asking for the rest.
//
//   node test/dav-paging-test.mjs
import { syncCollection } from '../server/dav/sync.js';

let pass = 0, fail = 0;
const ok = (c, m, e = '') => { if (c) { pass++; console.log('  ✓ ' + m); } else { fail++; console.log('  ✗ ' + m + (e ? ' — ' + e : '')); } };

const URL_ = 'https://dav.example/cal/';
const items = Array.from({ length: 620 }, (_, i) => `/cal/e${i}.ics`);

/** A server that pages its answer, `size` items at a time. */
function fakeServer({ size = 250, ctag = 'c1', deleteOnPage2 = null } = {}) {
  const calls = [];
  return {
    calls,
    async propfind() { return [{ href: '/cal/', status: 200, props: { getctag: ctag, 'sync-token': 'tok-head' } }]; },
    async report(url, body) {
      const tok = /<sync-token>([^<]*)</.exec(body)[1];
      calls.push(tok);
      const from = tok.startsWith('page:') ? Number(tok.slice(5)) : 0;
      const slice = items.slice(from, from + size);
      const rows = slice.map((href) => ({ href, status: 0, props: { getetag: `"${href}"` } }));
      if (deleteOnPage2 && from === size) rows.push({ href: deleteOnPage2, status: 404, props: {} });
      const end = from + size >= items.length;
      if (!end) rows.push({ href: '/cal/', status: 507, props: {} });
      return { rows, syncToken: end ? 'done' : `page:${from + size}` };
    },
  };
}

console.log('a first sync follows every page');
{
  const s = fakeServer();
  const r = await syncCollection(s, { url: URL_, kind: 'caldav' });
  ok(r.changed.length === 620, 'all 620 items, not just the first page', String(r.changed.length));
  ok(s.calls.length === 3, 'in three requests', String(s.calls.length));
  ok(r.full === true, 'and it is reported as the complete collection');
  ok(!r.changed.some((c) => c.href === '/cal/'), 'the "there is more" marker is not taken for an item');
  ok(r.syncToken.endsWith('done'), 'the token kept is the LAST one, which continues after everything');
}

console.log('\na deletion on a later page is still a deletion');
{
  const s = fakeServer({ deleteOnPage2: '/cal/gone.ics' });
  const r = await syncCollection(s, { url: URL_, kind: 'caldav', syncToken: 'paged:old' });
  ok(r.removed.includes('/cal/gone.ics'), 'reported as removed');
  ok(r.full === false, 'and a delta stays a delta');
}

console.log('\na collection synced before paging is repaired by itself');
{
  const s = fakeServer();
  // What an older version stored after reading one page: an unmarked token and
  // the ctag that would otherwise make every poll say "unchanged".
  const r = await syncCollection(s, { url: URL_, kind: 'caldav', syncToken: 'page:250', ctag: 'c1' });
  ok(r.full === true && r.changed.length === 620, 'it is read again in full, once', `${r.full} ${r.changed.length}`);
  ok(s.calls[0] === '', 'from the start — not from the old token');
  const again = await syncCollection(fakeServer(), { url: URL_, kind: 'caldav', syncToken: r.syncToken, ctag: r.ctag });
  ok(again.unchanged === true, 'and after that, a quiet poll is quiet again');
  ok(again.syncToken === r.syncToken, 'keeping its token as it was');
}

console.log('\na server that keeps saying "more" is bounded');
{
  const s = { calls: 0,
    async propfind() { return [{ href: '/cal/', status: 200, props: { getctag: 'x' } }]; },
    async report() { this.calls++; return { rows: [{ href: '/cal/', status: 507, props: {} }], syncToken: 'same' }; } };
  const r = await syncCollection(s, { url: URL_, kind: 'caldav' });
  ok(s.calls <= 2, 'a token that does not move stops the loop at once', String(s.calls));
  ok(Array.isArray(r.changed), 'and the run still returns');
}

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
