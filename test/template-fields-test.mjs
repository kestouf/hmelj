// Template {fields}: filled on insertion, left visible when there is no value.
import fs from 'node:fs';
new Function(fs.readFileSync(new URL('../public/js/templateFields.js', import.meta.url), 'utf8'))();
const TF = globalThis.TemplateFields;
let pass = 0, fail = 0;
const ok = (c, m) => { if (c) { pass++; console.log('  ✓', m); } else { fail++; console.log('  ✗', m); } };

ok(TF.fill('Bonjour {first_name},', { first_name: 'Jean' }) === 'Bonjour Jean,', 'fills a known field');
ok(TF.fill('Bonjour {first_name},', { first_name: '' }) === 'Bonjour {first_name},', 'an empty value leaves the field visible');
ok(TF.fill('Prix {total}', {}) === 'Prix {total}', 'an unknown field is left alone');
ok(TF.fill('<p>{name}</p>', { name: 'A <b>&' }, { html: true }) === '<p>A &lt;b&gt;&amp;</p>', 'values are escaped for the rich editor');
ok(TF.fill('{name}', { name: 'A <b>' }) === 'A <b>', 'plain text is not escaped');
const s1 = TF.splitName('Jean-Pierre Créant');
ok(s1.first === 'Jean-Pierre' && s1.last === 'Créant', 'first + last');
const s2 = TF.splitName('CREANT Jean Pierre');
ok(s2.first === 'Jean Pierre' && s2.last === 'CREANT', 'surname written first in capitals');
ok(TF.splitName('Madonna').first === 'Madonna', 'single word is the first name');
const r = TF.firstRecipient('"Dupont, Marie" <marie@x.fr>, b@y.fr');
ok(r.email === 'marie@x.fr', 'first recipient address from "Name <addr>"');
ok(TF.firstRecipient('b@y.fr, c@z.fr').email === 'b@y.fr' && TF.firstRecipient('b@y.fr').name === '', 'bare address');
ok(TF.has('Hi {first_name}') && !TF.has('Hi {nope}'), 'has() recognises only real fields');

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
