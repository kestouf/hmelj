// "Correct with AI": the preview diff (public/js/aiCorrect.js) and the
// server-side parsing of a model's answer (server/aiAssist.js).
//
//   node test/ai-correct-test.mjs
import fs from 'fs';
import vm from 'vm';
import assert from 'assert/strict';
import { parseArray, keepEdges } from '../server/aiAssist.js';

const src = fs.readFileSync(new URL('../public/js/aiCorrect.js', import.meta.url), 'utf8');
const ctx = vm.createContext({ window: {} });
vm.runInContext(src, ctx);
const A = ctx.window.AiCorrect;

let passed = 0;
const t = (name, fn) => { fn(); passed++; console.log('  ok  ' + name); };

t('identical text has no changes', () => {
  assert.equal(A.changeCount([['Bonjour à tous', 'Bonjour à tous']]), 0);
});
t('one changed word is one change, shown struck and inserted', () => {
  const a = 'Je vous envoit le devis.';
  const b = 'Je vous envoie le devis.';
  assert.equal(A.changeCount([[a, b]]), 1);
  assert.equal(A.diffHtml(a, b), 'Je vous <del class="ai-del">envoit</del><ins class="ai-ins">envoie</ins> le devis.');
});
t('separate fixes count separately, across fragments', () => {
  assert.equal(A.changeCount([['les chat sont la', 'les chats sont là'], ['merci', 'merci']]), 2);
});
t('text is escaped in the preview', () => {
  assert.ok(!A.diffHtml('<b>x</b>', '<b>y</b>').includes('<b>'));
});
t('a model answer wrapped in a code fence still parses', () => {
  assert.deepEqual(parseArray('```json\n["a", "b"]\n```'), ['a', 'b']);
  assert.equal(parseArray('Sorry, no.'), null);
});
t('a fragment keeps the spaces at its edges', () => {
  assert.equal(keepEdges(' envoit ', 'envoie'), ' envoie ');
  assert.equal(keepEdges('Bonjour', ' Bonjour '), 'Bonjour');
});
console.log(`${passed} passed`);

// ── rewrite / summary answers ──
import { stripWrapping, REWRITE_MODES } from '../server/aiAssist.js';
{
  let n = 0;
  assert.equal(stripWrapping('```\nBonjour,\n\nMerci.\n```'), 'Bonjour,\n\nMerci.'); n++;
  assert.equal(stripWrapping('"Bonjour"'), 'Bonjour'); n++;
  assert.equal(stripWrapping('Il a dit "oui" et "non"'), 'Il a dit "oui" et "non"'); n++;
  assert.deepEqual([...REWRITE_MODES].sort(), ['professional', 'rephrase', 'shorten', 'translate']); n++;
  console.log(`  ok  rewrite answers are unwrapped (${n} checks)`);
}
