/* Page smoke test: run each index.html's inline script in a minimal DOM stub,
 * walk every step (render must not throw), and check the final digest. */
'use strict';
const fs = require('fs');
const path = require('path');
const vm = require('vm');
const assert = require('assert');

// ---- tiny DOM stub ----
class ClassList {
  constructor(el) { this.el = el; this.set = new Set(); }
  add(...c) { c.forEach(x => this.set.add(x)); }
  remove(...c) { c.forEach(x => this.set.delete(x)); }
  toggle(c, force) { const on = force === undefined ? !this.set.has(c) : force; on ? this.set.add(c) : this.set.delete(c); return on; }
  contains(c) { return this.set.has(c); }
}
class Elem {
  constructor(tag) {
    this.tagName = (tag || 'div').toUpperCase();
    this.children = []; this.dataset = {}; this.style = {};
    this.classList = new ClassList(this);
    this._innerHTML = ''; this.textContent = ''; this.title = '';
    this.value = ''; this.placeholder = ''; this.disabled = false; this.checked = true;
    this.offsetWidth = 0; this.onclick = null; this.onchange = null;
  }
  set className(v) { this.classList.set = new Set(String(v).split(/\s+/).filter(Boolean)); }
  get className() { return [...this.classList.set].join(' '); }
  set innerHTML(v) { this._innerHTML = String(v); this.children = []; }
  get innerHTML() { return this._innerHTML; }
  appendChild(c) { this.children.push(c); return c; }
  removeChild(c) { this.children = this.children.filter(x => x !== c); }
  querySelectorAll(sel) {
    // support 'button' and 'button.chip[data-sample]'
    const out = [];
    const walk = (e) => {
      for (const c of e.children) {
        if (sel === 'button' && c.tagName === 'BUTTON') out.push(c);
        if (sel.startsWith('button.chip') && c.tagName === 'BUTTON' && c.classList.contains('chip')) {
          if (sel.includes('[data-sample]') && c.dataset.sample !== undefined) out.push(c);
          else if (sel.includes('[data-long]') && c.dataset.long !== undefined) out.push(c);
          else if (!sel.includes('[')) out.push(c);
        }
        walk(c);
      }
    };
    walk(this);
    return out;
  }
  querySelector(sel) { return this.querySelectorAll(sel)[0] || null; }
  scrollIntoView() {}
  select() {}
}

function makeDocument(ids) {
  const byId = {};
  ids.forEach(id => { byId[id] = new Elem(id.includes('input') && id === 'msg-input' ? 'textarea' : 'div'); });
  byId['msg-input'].tagName = 'TEXTAREA';
  byId['speed-select'].tagName = 'SELECT';
  byId['speed-select'].value = '800';
  byId['chk-skip'].tagName = 'INPUT';
  const body = new Elem('body');
  const doc = {
    documentElement: { lang: '' },
    title: '',
    body,
    getElementById: id => byId[id] || null,
    createElement: tag => new Elem(tag),
    querySelectorAll: sel => {
      if (sel === '[data-i18n]' || sel === '[data-i18n-html]' || sel === '[data-i18n-title]') return [];
      return body.querySelectorAll(sel);
    },
    querySelector: sel => body.querySelector(sel),
    addEventListener: () => {},
    execCommand: () => true
  };
  // register sample chips + long chip under body so page code can bind them
  const samples = ['abc', '', 'hello world'];
  samples.forEach(s => { const b = new Elem('button'); b.className = 'chip'; b.dataset.sample = s; body.appendChild(b); });
  const bl = new Elem('button'); bl.className = 'chip'; bl.dataset.long = '1'; body.appendChild(bl);
  return { doc, byId };
}

const pages = [
  { dir: 'md5', engine: 'md5.js', global: 'MD5Viz', fn: 'md5Hex',
    ids: ['toast','stage','stage-phase-tag','step-title','step-label','progress-bar','btn-prev','btn-first','btn-next','btn-last','phase-nav','result-card','hash-out','result-meta','h-table','verify-line','input-stats','controls','stage-card','msg-input','speed-select','chk-skip','algo-formula','btn-build','btn-play','btn-copy'] },
];
pages[0].ids = pages[0].ids; // same id set works for all pages
const all = [
  { dir: 'md5', engine: 'md5.js', global: 'MD5Viz', fn: 'md5Hex', msg: 'abc', want: '900150983cd24fb0d6963f7d28e17f72' },
  { dir: 'sha1', engine: 'sha1.js', global: 'SHA1Viz', fn: 'sha1Hex', msg: 'abc', want: 'a9993e364706816aba3e25717850c26c9cd0d89d' },
  { dir: 'ripemd160', engine: 'ripemd160.js', global: 'RIPEMD160Viz', fn: 'ripemd160Hex', msg: 'abc', want: '8eb208f7e05d987a9b044a8e98c6b087f15a0bfc' },
  { dir: 'sm3', engine: 'sm3.js', global: 'SM3Viz', fn: 'sm3Hex', msg: 'abc', want: '66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0' },
  { dir: 'blake3', engine: 'blake3.js', global: 'BLAKE3Viz', fn: 'blake3Hex', msg: 'abc', want: '6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85' },
  { dir: 'keccak', engine: 'keccak.js', global: 'KeccakViz', fn: 'keccak256Hex', msg: 'abc', want: '4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45' },
];

for (const p of all) {
  const dir = path.join(__dirname, p.dir);
  const html = fs.readFileSync(path.join(dir, 'index.html'), 'utf8');
  const scripts = [...html.matchAll(/<script>([\s\S]*?)<\/script>/g)].map(m => m[1]);
  assert.strictEqual(scripts.length, 1, `${p.dir}: expected one inline script`);
  const engineSrc = fs.readFileSync(path.join(dir, p.engine), 'utf8');

  const { doc, byId } = makeDocument(pages[0].ids);
  byId['msg-input'].value = p.msg;

  const sandbox = {
    document: doc,
    window: null,
    self: null,
    localStorage: { getItem: () => null, setItem: () => {} },
    navigator: {},
    TextEncoder, TextDecoder,
    setTimeout: (fn) => 0, clearTimeout: () => {},
    console, Math, Object, Array, String, Number, JSON, parseInt, isNaN, Uint8Array, Buffer
  };
  sandbox.window = sandbox;
  sandbox.self = sandbox;
  sandbox.globalThis = sandbox;
  vm.createContext(sandbox);
  vm.runInContext(engineSrc, sandbox, { filename: p.engine });
  assert.ok(sandbox[p.global], `${p.dir}: engine global missing`);
  vm.runInContext(scripts[0], sandbox, { filename: p.dir + '/inline.js' });

  // The page auto-builds on load. Extract state via the step label.
  const label = byId['step-label'].textContent;
  const m = label.match(/^(\d+) \/ (\d+)$/);
  assert.ok(m, `${p.dir}: bad step label "${label}"`);
  const total = parseInt(m[2], 10);
  assert.ok(total > 50, `${p.dir}: too few steps (${total})`);

  // Walk forward through EVERY step via the Next button; each render must succeed.
  for (let i = 1; i < total; i++) {
    byId['btn-next'].onclick();
    const lm = byId['step-label'].textContent.match(/^(\d+) \/ (\d+)$/);
    assert.strictEqual(parseInt(lm[1], 10), i + 1, `${p.dir}: step advance mismatch at ${i}`);
    assert.ok(byId['stage'].children.length > 0, `${p.dir}: empty stage at step ${i + 1}`);
    assert.ok(byId['step-title'].textContent.length > 0, `${p.dir}: empty title at step ${i + 1}`);
  }
  // Final step: result card visible, digest correct (strip per-word grouping spans)
  assert.ok(!byId['result-card'].classList.contains('hidden'), `${p.dir}: result card hidden at end`);
  const flat = s => s.replace(/<[^>]*>/g, '');
  assert.ok(flat(byId['hash-out'].innerHTML).includes(p.want), `${p.dir}: digest mismatch in result card`);
  // Walk back to start
  for (let i = total - 1; i > 0; i--) byId['btn-prev'].onclick();
  assert.strictEqual(byId['step-label'].textContent, `1 / ${total}`);
  // Jump buttons
  byId['btn-last'].onclick();
  assert.strictEqual(byId['step-label'].textContent, `${total} / ${total}`);
  byId['btn-first'].onclick();
  assert.strictEqual(byId['step-label'].textContent, `1 / ${total}`);
  // Rebuild with a multi-block input and walk milestones via play tick path (nextMilestone is internal; use last)
  byId['msg-input'].value = 'x'.repeat(200);
  byId['btn-build'].onclick();
  const t2 = parseInt(byId['step-label'].textContent.split('/')[1], 10);
  assert.ok(t2 > total, `${p.dir}: multi-block trace should have more steps`);
  byId['btn-last'].onclick();
  const eng = sandbox[p.global];
  const want2 = eng[p.fn](Array.from(Buffer.from('x'.repeat(200))));
  assert.ok(flat(byId['hash-out'].innerHTML).includes(want2), `${p.dir}: multi-block digest mismatch`);

  console.log(`${p.dir}: OK — ${total} steps walked (abc), ${t2} steps (200-byte multi-block), digests verified`);
}
console.log('\nALL PAGE SMOKE TESTS PASSED');