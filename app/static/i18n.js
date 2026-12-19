/* VPS Panel — UI language (Polish source, English translation at runtime).
 *
 * The panel is written in Polish. In English mode this script swaps Polish text
 * for English using window.I18N_EN (i18n-en.js): text nodes, placeholders,
 * titles, alert/confirm/prompt and the page title, including content added
 * later (a MutationObserver watches the page). Matching, in order:
 *   1. the whole text (whitespace-normalised),
 *   2. the whole text against keys with {0}-style placeholders,
 *   3. longer phrases inside the text (server errors glued to command output).
 * Elements with translate="no" (or inside one) are left alone: user data.
 * Language: localStorage "panel_lang" ("pl" | "en"), synced with the account.
 */
(function () {
  const STORE = 'panel_lang';
  const lang = (() => { try { return localStorage.getItem(STORE) === 'en' ? 'en' : 'pl'; } catch (_) { return 'pl'; } })();
  document.documentElement.lang = lang;

  const api = {
    lang,
    set(newLang, reload = true) {
      newLang = newLang === 'en' ? 'en' : 'pl';
      try { localStorage.setItem(STORE, newLang); } catch (_) {}
      if (reload && newLang !== lang) location.reload();
    },
    t: s => s,
    missing: new Set(),
  };
  window.i18n = api;
  if (lang !== 'en' || !window.I18N_EN) return;

  const DICT = window.I18N_EN;
  const norm = s => s.replace(/\s+/g, ' ').trim();
  const esc = s => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const PH = /\{(\d+)\}/g;

  const exact = new Map();
  const patterns = [];    // whole-text keys with placeholders
  const inner = [];       // phrases with placeholders, matched inside longer text
  const phrases = [];     // literal phrases, matched inside longer text
  for (const [k, v] of Object.entries(DICT)) {
    if (!v) continue;
    if (!/\{\d+\}/.test(k)) {
      exact.set(k, v);
      if (k.length >= 10 && (/\s/.test(k) || /[ąćęłńóśźż]/i.test(k))) phrases.push(k);
      continue;
    }
    const order = [];
    const build = cap => k.split(PH).map((part, i) => {
      if (i % 2) { order.push(part); return cap; }
      return esc(part).replace(/ /g, '\\s+');
    }).join('');
    const src = build('([\\s\\S]+?)');
    // captured pieces can be Polish too (a label glued in by the page) — translate them as well
    const make = repl => (m, ...g) => repl.replace(PH, (_, n) => {
      const piece = g[order.indexOf(n)];
      return typeof piece === 'string' ? translate(piece) : '';
    });
    const lit = k.replace(PH, '').replace(/\s/g, '').length;
    patterns.push({ re: new RegExp('^' + src + '$'), fn: make(v), lit });
    if (!/^\{\d+\}/.test(k) && !/\{\d+\}$/.test(k) && lit >= 8) {
      // inside longer text a placeholder stands for one short token (a name, a number)
      order.length = 0;
      inner.push({ re: new RegExp(build('([^\\s()]{1,64}?)'), 'g'), fn: make(v), lit });
    }
  }
  // most specific first: more literal text wins over a pattern that is mostly placeholders
  patterns.sort((a, b) => b.lit - a.lit);
  inner.sort((a, b) => b.lit - a.lit);
  phrases.sort((a, b) => b.length - a.length);
  const phraseRe = phrases.length ? new RegExp(phrases.map(p => esc(p).replace(/ /g, '\\s+')).join('|'), 'g') : null;
  const POLISH = /[ąćęłńóśźżĄĆĘŁŃÓŚŹŻ]/;

  function translate(text) {
    if (!text || !/[A-Za-zÀ-ž]/.test(text)) return text;
    const core = text.trim();
    if (!core) return text;
    const lead = text.slice(0, text.indexOf(core[0]));
    const trail = text.slice(text.lastIndexOf(core[core.length - 1]) + 1);
    const n = norm(core);
    let out = exact.get(n);
    if (out === undefined) {
      // server errors look like "<step label>: <command output>" — translate the label, keep the output
      const m = /^([^:\n]{3,120}?): ([\s\S]+)$/.exec(core);
      if (m && exact.has(norm(m[1]))) out = exact.get(norm(m[1])) + ': ' + translate(m[2]);
    }
    if (out === undefined) {
      for (const p of patterns) {
        if (p.re.test(n)) { out = n.replace(p.re, p.fn); break; }
      }
    }
    if (out === undefined && core.length >= 10) {
      let s = core;
      for (const p of inner) s = s.replace(p.re, p.fn);
      if (phraseRe) s = s.replace(phraseRe, m => exact.get(norm(m)) ?? m);
      if (s !== core) out = s;
    }
    if (out === undefined) {
      if (POLISH.test(core)) api.missing.add(n);
      return text;
    }
    // translated fragments may hold placeholders that are themselves Polish (e.g. a nested label)
    return lead + out + trail;
  }
  api.t = translate;

  const SKIP_TAGS = new Set(['SCRIPT', 'STYLE', 'TEXTAREA', 'CODE', 'NOSCRIPT']);
  const skipped = el => !el || SKIP_TAGS.has(el.tagName) || !!el.closest('[translate="no"], .notranslate, [contenteditable="true"]');
  const ATTRS = ['placeholder', 'title', 'aria-label'];

  function doText(node) {
    if (skipped(node.parentElement)) return;
    const t = translate(node.data);
    if (t !== node.data) node.data = t;
  }
  function doAttrs(el) {
    if (skipped(el)) return;
    for (const a of ATTRS) {
      const v = el.getAttribute(a);
      if (v) { const t = translate(v); if (t !== v) el.setAttribute(a, t); }
    }
    if (el.tagName === 'INPUT' && (el.type === 'submit' || el.type === 'button') && el.value) {
      const t = translate(el.value); if (t !== el.value) el.value = t;
    }
    if (el.tagName === 'OPTION' && el.text) {
      const t = translate(el.text); if (t !== el.text) el.text = t;
    }
  }
  function walk(root) {
    if (root.nodeType === 3) return doText(root);
    if (root.nodeType !== 1 || SKIP_TAGS.has(root.tagName)) return;
    doAttrs(root);
    const tw = document.createTreeWalker(root, NodeFilter.SHOW_ELEMENT | NodeFilter.SHOW_TEXT);
    let node;
    while ((node = tw.nextNode())) {
      if (node.nodeType === 3) doText(node);
      else doAttrs(node);
    }
  }

  const obs = new MutationObserver(list => {
    for (const m of list) {
      if (m.type === 'childList') m.addedNodes.forEach(walk);
      else if (m.type === 'characterData') doText(m.target);
      else if (m.type === 'attributes') doAttrs(m.target);
    }
  });
  obs.observe(document.documentElement, { childList: true, subtree: true, characterData: true, attributes: true, attributeFilter: ATTRS });

  const fixTitle = () => { const t = translate(document.title); if (t !== document.title) document.title = t; };
  document.addEventListener('DOMContentLoaded', () => { walk(document.body); fixTitle(); });
  new MutationObserver(fixTitle).observe(document.querySelector('title') || document.head, { childList: true, characterData: true, subtree: true });

  const _alert = window.alert.bind(window), _confirm = window.confirm.bind(window), _prompt = window.prompt.bind(window);
  window.alert = msg => _alert(translate(String(msg ?? '')));
  window.confirm = msg => _confirm(translate(String(msg ?? '')));
  window.prompt = (msg, def) => _prompt(translate(String(msg ?? '')), def);
})();
