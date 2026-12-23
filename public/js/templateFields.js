/*
 * Fields a template can carry, filled in when it is inserted.
 *
 * A template is boilerplate; what makes it awkward is the one or two words in
 * it that change every time — who it is to, today's date. These are written in
 * braces ({first_name}) and swapped for their value as the template goes into
 * the message. A field whose value isn't known (no recipient yet, a recipient
 * with no name on record) is left exactly as written, so the gap is visible in
 * the draft rather than silently becoming nothing.
 *
 * Pure: no DOM, no API. compose.js gathers the values and hands them in.
 */
(function (root) {
  const FIELDS = ['first_name', 'last_name', 'name', 'email', 'date', 'time', 'my_name', 'my_email'];

  const esc = (s) => String(s).replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));

  /** "Jean-Pierre Créant" → first "Jean-Pierre", last "Créant". "CREANT Jean
   *  Pierre", the way some address books store it, stays as given: guessing
   *  which half is which is worse than the user seeing the full name. */
  function splitName(name) {
    const n = String(name || '').trim().replace(/\s+/g, ' ');
    if (!n) return { first: '', last: '' };
    const parts = n.split(' ');
    if (parts.length === 1) return { first: n, last: '' };
    // An all-caps first word is a surname written first (French habit).
    if (parts[0].length > 1 && parts[0] === parts[0].toUpperCase() && /\p{L}/u.test(parts[0])) {
      return { first: parts.slice(1).join(' '), last: parts[0] };
    }
    return { first: parts[0], last: parts.slice(1).join(' ') };
  }

  /** First entry of a To field: "Name <a@b>" or a bare address. */
  function firstRecipient(to) {
    // Split on commas outside quotes: "Dupont, Marie" <m@x> is one person.
    const first = (String(to || '').match(/(?:"[^"]*"|[^,;"])+/g) || []).map((s) => s.trim()).find(Boolean) || '';
    const m = first.match(/^\s*"?([^"<]*?)"?\s*<([^>]+)>\s*$/);
    if (m) return { name: m[1].trim(), email: m[2].trim() };
    return { name: '', email: first };
  }

  /**
   * `values` is {first_name, name, …}; missing or empty ones are left as
   * written. `html` true escapes the values, for the rich editor.
   */
  function fill(text, values, { html = false } = {}) {
    return String(text || '').replace(/\{([a-z_]+)\}/g, (whole, key) => {
      const v = values?.[key];
      if (!FIELDS.includes(key) || v == null || v === '') return whole;
      return html ? esc(v) : String(v);
    });
  }

  const has = (text) => /\{(?:first_name|last_name|name|email|date|time|my_name|my_email)\}/.test(String(text || ''));

  const api = { FIELDS, splitName, firstRecipient, fill, has };
  if (typeof module === 'object' && module.exports) module.exports = api;
  else root.TemplateFields = api;
})(typeof globalThis !== 'undefined' ? globalThis : this);
