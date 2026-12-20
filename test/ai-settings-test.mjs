// Settings › Admin › AI tools (server/aiAssist.js#adminSave/adminView).
//
// What must hold: nothing is on until an admin sets it; the key is stored
// encrypted and never returned; environment variables win over the file,
// field by field, as they do for the OAuth providers.
//
//   node test/ai-settings-test.mjs
import fs from 'fs';
import os from 'os';
import path from 'path';

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hmelj-ai-'));
process.env.DATA_DIR = dir;
process.env.HMELJ_SECRET ||= 'ab'.repeat(32);
for (const k of ['AI_PROVIDER', 'AI_API_KEY', 'AI_MODEL', 'AI_BASE_URL']) delete process.env[k];
const ai = await import('../server/aiAssist.js');

let pass = 0, fail = 0;
const ok = (c, m, e = '') => { if (c) { pass++; console.log('  ✓ ' + m); } else { fail++; console.log('  ✗ ' + m + (e ? ' — ' + e : '')); } };
const KEY = 'sk-ant-test-0123456789';

console.log('off until an admin sets it');
ok(ai.enabled() === false && ai.describe() === null, 'a fresh install has no AI at all');

console.log('\nsaving a key');
let v = ai.adminSave({ provider: 'anthropic', apiKey: KEY });
ok(ai.enabled() === true, 'turns the tools on');
ok(ai.describe().model === 'claude-haiku-5-5', 'with the provider\'s default model');
ok(v.hasKey === true && !JSON.stringify(v).includes(KEY), 'the admin view says a key is set — and never shows it');
const raw = fs.readFileSync(path.join(dir, 'ai.json'), 'utf8');
ok(!raw.includes(KEY), 'and it is encrypted on disk');
ok((fs.statSync(path.join(dir, 'ai.json')).mode & 0o777) === 0o600, 'in a file only the server can read');

console.log('\nediting without retyping the key');
v = ai.adminSave({ provider: 'anthropic', apiKey: '', model: 'claude-sonnet-5-5' });
ok(v.hasKey && ai.enabled(), 'an empty key field keeps the stored key');
ok(ai.describe().model === 'claude-sonnet-5-5', 'while the model changes');

console.log('\nthe environment wins');
process.env.AI_MODEL = 'from-env';
ok(ai.describe().model === 'from-env', 'AI_MODEL overrides the saved model');
ok(ai.adminView().envManaged.model === true, 'and the admin view says that field is pinned');
delete process.env.AI_MODEL;

console.log('\na local model needs no key');
ai.adminSave({ clearKey: true });
ok(ai.enabled() === false, 'removing the key turns the tools off');
ai.adminSave({ provider: 'openai', baseUrl: 'http://ollama:11434/v1', model: 'qwen2.5:7b' });
ok(ai.enabled() === true && ai.describe().provider === 'openai', 'an OpenAI-compatible base URL alone is enough');

console.log('\nbad input');
let threw = false; try { ai.adminSave({ baseUrl: 'ollama:11434' }); } catch { threw = true; }
ok(threw, 'a base URL without http(s):// is refused');
threw = false; try { ai.adminSave({ provider: 'gemini-magic' }); } catch { threw = true; }
ok(threw, 'an unknown provider is refused');

fs.rmSync(dir, { recursive: true, force: true });
console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
