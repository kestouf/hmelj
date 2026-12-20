// Hmelj — pure helpers for the composer's "Correct with AI" (see compose.js
// and server/aiAssist.js). No DOM access here, so test/ai-correct-test.mjs can
// load it in Node.
const AiCorrect = (() => {
  const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

  /** Words and the runs of spaces/punctuation between them, so a diff can say
   *  "this word changed" instead of "these 40 characters changed". */
  function tokens(s) {
    return String(s).match(/[\p{L}\p{N}_'’-]+|\s+|[^\p{L}\p{N}_'’\s-]/gu) || [];
  }

  /** Longest-common-subsequence diff over tokens: [{op:'=', '-', '+', text}].
   *  Mail-sized texts only (the server caps at 20 000 characters); past a
   *  size where the table would be silly, the whole thing is one replacement. */
  function diff(a, b) {
    const x = tokens(a), y = tokens(b);
    if (x.length * y.length > 4e6) return [{ op: '-', text: a }, { op: '+', text: b }];
    const n = x.length, m = y.length;
    const t = Array.from({ length: n + 1 }, () => new Uint32Array(m + 1));
    for (let i = n - 1; i >= 0; i--) {
      for (let j = m - 1; j >= 0; j--) {
        t[i][j] = x[i] === y[j] ? t[i + 1][j + 1] + 1 : Math.max(t[i + 1][j], t[i][j + 1]);
      }
    }
    const out = [];
    const push = (op, text) => {
      const last = out[out.length - 1];
      if (last && last.op === op) last.text += text; else out.push({ op, text });
    };
    let i = 0, j = 0;
    while (i < n && j < m) {
      if (x[i] === y[j]) { push('=', x[i]); i++; j++; }
      else if (t[i + 1][j] >= t[i][j + 1]) push('-', x[i++]);
      else push('+', y[j++]);
    }
    while (i < n) push('-', x[i++]);
    while (j < m) push('+', y[j++]);
    return out;
  }

  /** Escaped HTML of the diff: removed text struck through, added text marked. */
  function diffHtml(a, b) {
    return diff(a, b).map((d) => (d.op === '=' ? esc(d.text)
      : d.op === '-' ? `<del class="ai-del">${esc(d.text)}</del>`
        : `<ins class="ai-ins">${esc(d.text)}</ins>`)).join('');
  }

  /** How many separate changes — "3 corrections" in the preview's title. */
  function changeCount(pairs) {
    let n = 0;
    for (const [a, b] of pairs) {
      let inChange = false;
      for (const d of diff(a, b)) {
        if (d.op === '=') { if (!/^\s*$/.test(d.text)) inChange = false; continue; }
        if (!inChange) { n++; inChange = true; }
      }
    }
    return n;
  }

  return { tokens, diff, diffHtml, changeCount };
})();

window.AiCorrect = AiCorrect;
