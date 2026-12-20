// Pull to refresh on the message list (public/js/pullRefresh.js): the
// gesture's distance curve, and that only a downward pull from the top of the
// list counts — a row's sideways swipe and an ordinary scroll are not ours.
//
//   node test/pull-refresh-test.mjs
import fs from 'fs';
import vm from 'vm';

let pass = 0, fail = 0;
const ok = (c, m) => { if (c) { pass++; console.log('  ✓ ' + m); } else { fail++; console.log('  ✗ ' + m); } };

function el(extra = {}) {
  const l = {};
  return {
    listeners: l, style: {}, scrollTop: 0, children: [],
    classList: { s: new Set(), add(c) { this.s.add(c); }, remove(c) { this.s.delete(c); }, toggle(c, on) { on ? this.s.add(c) : this.s.delete(c); }, has(c) { return this.s.has(c); } },
    setAttribute() {},
    getBoundingClientRect: () => ({ top: 0 }),
    set innerHTML(_) { this.firstChild = { style: {} }; },
    appendChild(c) { this.children.push(c); },
    addEventListener(t, fn) { (l[t] ||= []).push(fn); },
    fire(t, e) { for (const fn of l[t] || []) fn(e); },
    ...extra,
  };
}
const ctx = { window: {}, console, document: { createElement: () => el() } };
vm.createContext(ctx);
vm.runInContext(fs.readFileSync(new URL('../public/js/pullRefresh.js', import.meta.url), 'utf8'), ctx);
const P = ctx.window.PullRefresh;

console.log('distance');
ok(P.distance(-20) === 0 && P.distance(0) === 0, 'nothing for an upward or no movement');
ok(P.distance(30) > 0 && P.distance(30) < 30, 'follows the finger at first');
ok(P.distance(2000) === P.MAX, 'and cannot be dragged past its maximum');
ok(P.distance(200) >= P.THRESHOLD, 'a deliberate pull reaches the threshold');

const touch = (x, y) => ({ identifier: 1, clientX: x, clientY: y });
function gesture(list, moves, { start = [100, 100] } = {}) {
  list.fire('touchstart', { touches: [touch(...start)] });
  let prevented = false;
  for (const [x, y] of moves) list.fire('touchmove', { touches: [touch(x, y)], cancelable: true, preventDefault() { prevented = true; } });
  list.fire('touchend', {});
  return prevented;
}

console.log('\nwhat counts as a pull');
{
  const list = el(), host = el();
  let n = 0;
  P.attach(list, host, async () => { n++; });
  const prevented = gesture(list, [[100, 120], [102, 200], [103, 320]]);
  await new Promise((r) => setTimeout(r, 0));
  ok(n === 1, 'a long downward pull at the top refreshes');
  ok(prevented, 'and the list does not scroll or bounce under the finger meanwhile');

  gesture(list, [[100, 115], [101, 130]]);
  await new Promise((r) => setTimeout(r, 0));
  ok(n === 1, 'a short pull springs back without refreshing');

  gesture(list, [[130, 104], [200, 110], [260, 150]]);
  await new Promise((r) => setTimeout(r, 0));
  ok(n === 1, 'a sideways swipe (a row action) is left alone');

  list.scrollTop = 300;
  gesture(list, [[100, 200], [100, 400]]);
  await new Promise((r) => setTimeout(r, 0));
  ok(n === 1, 'pulling down in the middle of the list just scrolls it');
  list.scrollTop = 0;

  gesture(list, [[100, 60], [100, 0]]);
  await new Promise((r) => setTimeout(r, 0));
  ok(n === 1, 'an upward scroll from the top is not a pull');
}

console.log('\nwhen it is switched off');
{
  const list = el(), host = el();
  let n = 0, on = false;
  P.attach(list, host, async () => { n++; }, () => on);
  gesture(list, [[100, 200], [100, 400]]);
  await new Promise((r) => setTimeout(r, 0));
  ok(n === 0, 'nothing happens while disabled (selection mode)');
}

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
