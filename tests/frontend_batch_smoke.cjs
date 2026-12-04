// DOM simulation for actual app.js event wiring; this is not visual/browser QA.
const fs = require('fs');
const vm = require('vm');
const assert = require('assert/strict');
const root = require('path').resolve(__dirname, '..');
const html = fs.readFileSync(root + '/app/static/index.html', 'utf8');
const ids = [...html.matchAll(/\bid="([^"]+)"/g)].map(m => m[1]);
assert.equal(ids.length, new Set(ids).size, 'duplicate HTML ids');
class Element {
  constructor(tag = 'div') { this.tag = tag; this.children = []; this.listeners = {}; this.value = ''; this.hidden = false; this.disabled = false; this.dataset = {}; this.classList = { toggle() {}, add() {}, remove() {} }; this.attrs = {}; }
  set textContent(value) { this.text = String(value); this.children = []; }
  get textContent() { return (this.text || '') + this.children.map(n => n.textContent || '').join(''); }
  append(...nodes) { for (const n of nodes) this.children.push(...(n.fragment ? n.children : [typeof n === 'string' ? { textContent: n } : n])); }
  replaceChildren(...nodes) { this.children = []; this.text = ''; this.append(...nodes); }
  setAttribute(k, v) { this.attrs[k] = v; }
  removeAttribute(k) { delete this.attrs[k]; }
  addEventListener(name, cb) { (this.listeners[name] ||= []).push(cb); }
  async fire(name) { for (const cb of this.listeners[name] || []) await cb({ preventDefault() {}, target: this }); }
  querySelector(tag) { return this.children.find(n => n.tag === tag) || new Element(tag); }
  reportValidity() { return true; }
  focus() { doc.activeElement = this; } scrollIntoView() {} remove() {} click() {}
}
const elements = Object.fromEntries(ids.map(id => [id, new Element()]));
elements['batch-sample-size'].value = '10'; elements['batch-max-objects'].value = '50';
const doc = { hidden: false, title: '', body: new Element(), getElementById(id) { assert(elements[id], `Missing HTML control: ${id}`); return elements[id]; },
  createElement: tag => new Element(tag), createTextNode: textContent => ({ textContent }), createDocumentFragment() { const e = new Element(); e.fragment = true; return e; }, addEventListener() {} };
const directory = new Element();
const catalog = fs.readFileSync(root + '/app/static/tools.js', 'utf8').replace(/^export /gm, '');
vm.runInNewContext(catalog + '\nrenderToolDirectory(directory);', {
  document: { ...doc, createElementNS: (_, tag) => new Element(tag) }, directory
});
assert.deepEqual(directory.children.map(row => row.children[2]).filter(action => action.tag === 'a')
  .map(action => [action.href, action.dataset.route]),
  [['/tools/subdomains', 'discovery'], ['/tools/salesforce', 'salesforce'], ...['dns','tls','http','compare'].map(id => ['/tools/' + id, id])]);
const sourceId = 'f'.repeat(32), location = { pathname: '/tools/subdomains', search: '?scan=' + sourceId };
const source = { id: sourceId, domain: 'example.com', status: 'completed', count: 201, options: {}, created: 1, started: 1, finished: 2 };
const hosts = [{ host: 'api.example.com', sources: ['fixture'], ips: [], dns_status: 'no_records' }, { host: 'support.example.com', sources: ['fixture'], ips: [], dns_status: 'no_records' }];
const batches = [], sent = [];
const reachBatches = [], reachSent = [];
let activity = [], confirmDelete = true, deleteConflict = false;
const deletionRequests = [], confirmations = [];
const summary = b => { const { items, ...rest } = b; return rest; };
async function fetch(path, options = {}) {
  let value;
  if (path === '/api/session') value = { authenticated: true, csrf: 'test', engine_available: true };
  else if (path === '/api/activity') value = activity;
  else if (path === '/api/activity/delete') {
    const payload = JSON.parse(options.body); deletionRequests.push(payload);
    if (deleteConflict) return { ok: false, status: 409, json: async () => ({ error: 'Activity changed. Nothing was deleted.' }) };
    assert(payload.items.every(item => activity.some(a => a.id === item.id && a.delete_kind === item.kind && a.deletable)));
    const sources = new Set(payload.items.filter(i => i.kind === 'subdomains').map(i => i.id));
    activity = activity.filter(a => !payload.items.some(i => i.id === a.id && i.kind === a.delete_kind) && !(a.batch_id && sources.has(a.source_scan_id)));
    value = { deleted: payload.items.length };
  }
  else if (path === '/api/scans/' + sourceId) value = source;
  else if (path.startsWith('/api/scans/' + sourceId + '/results')) { const query = new URL(path, 'http://local').searchParams.get('q'); value = { total: query === 'support' ? 1 : 201, items: query === 'support' ? hosts.slice(1) : hosts }; }
  else if (path === '/api/scans/' + sourceId + '/sf-batches') {
    if (options.method === 'POST') {
      const payload = JSON.parse(options.body); sent.push(payload); const n = batches.length + 1;
      const host = payload.hosts ? payload.hosts[0] : 'support.example.com';
      const scan = { id: String(n).repeat(32), url: 'https://' + host, status: n === 1 ? 'completed' : 'running', verdict: n === 1 ? 'salesforce' : null, is_salesforce: n === 1, count: 0, options: {}, created: 1, started: 1, finished: n === 1 ? 2 : null };
      value = { id: String(n + 5).repeat(32), source_scan_id: sourceId, source_domain: 'example.com', created: n, started: 1, finished: n === 1 ? 2 : null, status: scan.status,
        total: 1, done: n === 1 ? 1 : 0, salesforce: n === 1 ? 1 : 0, leaking: 0, failed: 0, timed_out: 0, interrupted: 0, cancelled: 0, query: payload.q || '', cancel_requested: false, items: [scan] };
      batches.unshift(value);
    } else value = batches.map(summary);
  } else if (path.startsWith('/api/sf-batches/')) {
    const id = path.split('/')[3]; value = batches.find(b => b.id === id); assert(value);
    if (path.endsWith('/cancel')) { value.status = 'cancelled'; value.cancel_requested = true; value.cancelled = 1; value.done = 1; value.items[0].status = 'cancelled'; }
  } else if (path === '/api/scans/' + sourceId + '/reach-batches') {
    if (options.method === 'POST') {
      const payload = JSON.parse(options.body); reachSent.push(payload); const n = reachBatches.length + 1;
      const chosen = payload.hosts || ['api.example.com', 'support.example.com'];
      const items = chosen.map((host, i) => ({ host, state: 'done', reachable: i === 0, scheme: i === 0 ? 'https' : null, status: i === 0 ? 200 : null, server: i === 0 ? 'nginx' : null, final_url: i === 0 ? 'https://' + host + '/' : null, error: i === 0 ? null : 'refused', elapsed_ms: 5, details: {} }));
      value = { id: ('a' + n).repeat(16), source_scan_id: sourceId, source_domain: 'example.com', created: n, started: 1, finished: 2, status: 'completed',
        total: items.length, done: items.length, reachable: items.filter(x => x.reachable).length, unreachable: items.filter(x => !x.reachable).length, cancel_requested: false, query: payload.q || '', error: null, items };
      reachBatches.unshift(value);
    } else value = reachBatches.map(summary);
  } else if (path.startsWith('/api/reach-batches/')) {
    const id = path.split('/')[3]; value = reachBatches.find(b => b.id === id); assert(value);
    if (path.endsWith('/cancel')) { value.status = 'cancelled'; value.cancel_requested = true; }
  } else if (path.includes('/findings?')) value = { total: 0, items: [] };
  else if (path.startsWith('/api/sf-scans/')) { value = batches.flatMap(b => b.items).find(s => s.id === path.split('/')[3]); assert(value); }
  else throw new Error('Unexpected API path ' + path);
  return { ok: true, json: async () => structuredClone(value) };
}
const timers = new Map(); let timerId = 0;
const win = { scrollTo() {}, addEventListener() {}, history: { pushState(_, __, url) { const parsed = new URL(url, 'http://local'); location.pathname = parsed.pathname; location.search = parsed.search; }, replaceState(...args) { this.pushState(...args); } } };
const context = vm.createContext({ document: doc, window: win, location, fetch, URL, URLSearchParams, console, matchMedia: () => ({ matches: true }), navigator: {}, confirm: text => { confirmations.push(text); return confirmDelete; },
  setInterval() {}, clearTimeout(id) { timers.delete(id); }, setTimeout(cb, delay) { const id = ++timerId; timers.set(id, { cb, delay }); return id; },
  SUBDOMAINS: { path: '/tools/subdomains', name: 'Subdomain Finder' }, SALESFORCE: { path: '/tools/salesforce', name: 'Salesforce Detector' }, renderToolDirectory() {}, toolName: x => x });
const code = fs.readFileSync(root + '/app/static/app.js', 'utf8').replace(/^import .*;$/m, '');
vm.runInContext(code, context);
async function settle() { for (let i = 0; i < 30; i++) await new Promise(resolve => setImmediate(resolve)); }
(async () => {
  await settle(); assert.match(doc.title, /Subdomain Finder/); assert.equal(elements['result-rows'].children.length, 2);
  assert.equal(elements['sf-scan-matching'].disabled, true, 'large all-matching batch must be disabled');
  const checkbox = elements['result-rows'].children[0].children[0].children[0].children[0];
  checkbox.checked = true; await checkbox.fire('change'); assert.equal(elements['sf-scan-selected'].disabled, false);
  await elements['sf-scan-selected'].fire('click'); await settle(); assert.deepEqual(sent[0].hosts, ['api.example.com']);
  assert.match(elements['sf-batch-progress'].textContent, /1 of 1 hosts finished/); assert.equal(elements['sf-scan-selected'].disabled, true);
  elements.filter.value = 'support'; await elements.filter.fire('input');
  for (const [id, t] of [...timers]) if (t.delay === 200) { timers.delete(id); await t.cb(); }
  await settle(); assert.equal(elements['sf-scan-matching'].disabled, false);
  await elements['sf-scan-matching'].fire('click'); await settle(); assert.equal(sent[1].q, 'support'); assert(!('hosts' in sent[1]));
  assert.equal(elements['sf-scan-selected'].disabled, true, 'active batch blocks another launch');
  await elements['sf-batch-cancel'].fire('click'); await settle(); assert.equal(elements['sf-batch-cancel'].hidden, true);
  // Reachability batch: select a host, check selected, then check all matching.
  elements.filter.value = ''; await elements.filter.fire('input');
  for (const [id, t] of [...timers]) if (t.delay === 200) { timers.delete(id); await t.cb(); }
  await settle();
  const reachBox = elements['result-rows'].children[0].children[0].children[0].children[0];
  reachBox.checked = true; await reachBox.fire('change'); assert.equal(elements['reach-check-selected'].disabled, false);
  await elements['reach-check-selected'].fire('click'); await settle();
  assert.deepEqual(reachSent[0].hosts, ['api.example.com']);
  assert.match(elements['reach-batch-progress'].textContent, /1 of 1 hosts checked · 1 reachable · 0 unreachable/);
  assert.equal(elements['reach-batch-rows'].children.length, 1);
  assert.equal(elements['reach-batch-rows'].children[0].children[1].children[0].textContent, 'HTTPS');
  await elements['reach-check-matching'].fire('click'); await settle();
  assert.equal(reachSent[1].q, ''); assert(!('hosts' in reachSent[1]));
  assert.match(elements['reach-batch-progress'].textContent, /2 reachable · 1 unreachable|1 reachable · 1 unreachable/);
  Object.assign(batches[0].items[0], {
    status: 'completed', verdict: 'unable_to_verify',
    details: { discovery: { errors: [{ method: 'GET', url: 'https://support.example.com/', message: 'TLS certificate verification failed.' }] } }
  });
  const open = elements['sf-batch-rows'].children[0].children[3].children[0]; await open.fire('click'); await settle();
  assert.equal(location.pathname, '/tools/salesforce'); assert.match(elements['sf-target'].textContent, /support.example.com/);
  assert.match(elements['sf-verdict'].textContent, /Unable to verify/);
  assert.equal(elements['sf-diagnostics'].hidden, false);
  assert.match(elements['sf-diagnostic-list'].textContent, /TLS certificate verification failed/);
  const record = (id, tool, extra = {}) => ({ id: id.repeat(32), tool, label: `${id}.example.com`, created: 1, started: 1, finished: 2, status: 'completed', count: 0, verdict: null, delete_kind: tool, deletable: true, ...extra });
  activity = [record('a', 'subdomains'), record('b', 'salesforce'), record('c', 'salesforce', { batch_id: 'c'.repeat(32), source_scan_id: 'a'.repeat(32), delete_kind: 'salesforce_batch', total: 1, leaking: 0 }),
    record('d', 'salesforce', { status: 'running', deletable: false }), record('e', 'subdomains', { deletable: false }),
    record('9', 'salesforce', { batch_id: '9'.repeat(32), source_scan_id: 'e'.repeat(32), status: 'queued', delete_kind: 'salesforce_batch', deletable: false, total: 1, leaking: 0 })];
  await elements['refresh-history'].fire('click'); await settle();
  assert.equal(elements['history-list'].children.length, 6);
  assert.equal(elements['history-list'].children[4].children[0].disabled, true, 'source with active batch is protected');
  const search = elements['history-search'];
  search.value = 'SALESforce   completed'; await search.fire('input');
  assert.equal(elements['history-list'].children.length, 2);
  elements['history-select-all'].checked = true; await elements['history-select-all'].fire('change');
  assert.equal(elements['history-selection-count'].textContent, '2 selected');
  search.value = 'c.example.com'; await search.fire('input');
  await elements['refresh-history'].fire('click'); await settle();
  assert.equal(elements['history-list'].children.length, 1);
  assert.equal(elements['history-selection-count'].textContent, '1 selected');
  assert.equal(elements['recent-list'].children.length, 3);
  search.value = 'unknown domain'; await search.fire('input');
  assert.equal(elements['history-list'].children.length, 0);
  assert.equal(elements['history-empty'].hidden, true);
  assert.match(elements['history-matches'].textContent, /No matching/);
  search.value = ''; await search.fire('input');
  assert.equal(elements['history-list'].children.length, 6);
  assert.equal(elements['history-selection-count'].textContent, '0 selected');
  let activityChoice = elements['history-list'].children[0].children[0]; activityChoice.checked = true; await activityChoice.fire('change');
  assert.equal(elements['history-selection-count'].textContent, '1 selected');
  assert.equal(elements['history-select-all'].indeterminate, true);
  activityChoice.focus();
  await elements['refresh-history'].fire('click'); await settle();
  assert.equal(elements['history-list'].children[0].children[0].checked, true, 'selection survives polling');
  assert.equal(doc.activeElement, elements['history-list'].children[0].children[0], 'checkbox keyboard focus survives polling');
  await elements['history-clear-selection'].fire('click'); assert.equal(elements['history-selection-count'].textContent, '0 selected');
  elements['history-select-all'].checked = true; await elements['history-select-all'].fire('change');
  assert.equal(elements['history-selection-count'].textContent, '3 selected');
  confirmDelete = false; await elements['history-delete-selected'].fire('click'); assert.equal(deletionRequests.length, 0, 'cancelled confirmation must not mutate');
  confirmDelete = true; deleteConflict = true;
  await elements['history-delete-selected'].fire('click'); await settle();
  assert.equal(elements['history-selection-count'].textContent, '3 selected', 'failed deletion preserves selection');
  assert.match(elements['app-error'].textContent, /Nothing was deleted/);
  deleteConflict = false; await elements['history-delete-selected'].fire('click'); await settle();
  assert.deepEqual(deletionRequests.at(-1).items.map(i => i.kind), ['subdomains', 'salesforce', 'salesforce_batch']);
  assert.match(confirmations.at(-1), /also deletes its Salesforce and reachability batches/);
  assert.equal(elements['history-list'].children.length, 3); assert.equal(elements['history-delete-selected'].disabled, true);
  assert.equal(elements['history-selection-count'].textContent, '0 selected');
  assert.equal(elements['app-error'].hidden, true, 'successful retry clears the earlier conflict');
  console.log('PASS: Batch selection/filtering, progress, cancellation, result navigation; Activity multi-selection, select all, protected rows, refresh persistence, confirmation, conflict handling and mixed bulk deletion. DOM simulation only; no rendered layout assertion.');
})().catch(error => { console.error(error); process.exitCode = 1; });
