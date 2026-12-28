// Bounded stdio MCP. Reads only startup argv[2]; never runs commands or MCP paths.
import { readFileSync, statSync } from 'node:fs';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

const MAX_MSG = 64 * 1024, MAX_FILE = 256 * 1024, MAX_CASES = 32;
const ROUTES = new Set(['wt', 'ws', 'fallback']);
const PROTOCOL = '2024-11-05';
const finite = v => typeof v === 'number' && Number.isFinite(v);
function nums(src, keys) {
  if (!src || typeof src !== 'object' || Array.isArray(src)) return;
  const out = {};
  for (const k of keys) if (finite(src[k]) || typeof src[k] === 'boolean') out[k] = src[k];
  return Object.keys(out).length ? out : undefined;
}
function allowRoutes(list) {
  if (!Array.isArray(list)) return;
  return list.filter(r => ROUTES.has(r)).slice(0, 8);
}
function mapCases(list, map) {
  return Array.isArray(list) ? list.slice(0, MAX_CASES).map(map).filter(Boolean) : undefined;
}

export function projectReport(report) {
  const src = report && typeof report === 'object' && !Array.isArray(report) ? report : {};
  const fixtures = mapCases(src.fixtures, f => nums(f, ['limit', 'generation', 'cut', 'snapshotBytes', 'views', 'parity']));
  const out = nums(src, ['seed', 'dirty']) || {};
  if (fixtures) { out.fixtures = fixtures; out.parity = fixtures.length > 0 && fixtures.every(f => f.parity === true); }
  else if (typeof src.parity === 'boolean') out.parity = src.parity;
  if (src.browser && typeof src.browser === 'object') {
    const b = nums(src.browser, ['contexts', 'workers', 'cut', 'replayed', 'parity', 'revoked']) || {};
    const t = src.browser.transport;
    if (t && typeof t === 'object') {
      const tr = nums(t, ['protocol']) || {};
      const routes = allowRoutes(t.routes);
      if (routes) { tr.routes = routes; out.routes = routes; }
      if (Object.keys(tr).length) b.transport = tr;
    }
    if (Object.keys(b).length) out.browser = b;
  }
  if (src.load && typeof src.load === 'object') {
    const l = nums(src.load, ['seconds', 'tickHz', 'ticks', 'wallUs', 'rss']) || {};
    const cpu = nums(src.load.cpu, ['user', 'system']);
    if (cpu) l.cpu = cpu;
    l.cases = mapCases(src.load.cases, row => {
      const c = nums(row, ['players', 'ticks', 'inputs', 'egress', 'misses', 'snapshotBytes',
        'replaceUs', 'p50', 'p95', 'p99', 'rss']);
      if (!c) return null;
      const tickUs = nums(row.tickUs, ['count', 'p50', 'p95', 'p99']);
      if (tickUs) c.tickUs = tickUs;
      const used = nums(row.cpu, ['user', 'system']);
      if (used) c.cpu = used;
      return c;
    }) || [];
    out.load = l;
  }
  if (src.resident && typeof src.resident === 'object') {
    const r = nums(src.resident, ['workers', 'ticks']) || {};
    r.cases = mapCases(src.resident.cases, row =>
      nums(row, ['actors', 'linkedGroups', 'fullBytes', 'residentBytes', 'fullUs', 'residentUs', 'parity'])) || [];
    out.resident = r;
  }
  return out;
}

function readReport(path) {
  const st = statSync(path);
  if (!st.isFile() || st.size <= 0 || st.size > MAX_FILE) throw Error('report');
  return projectReport(JSON.parse(readFileSync(path, 'utf8')));
}
const send = obj => process.stdout.write(JSON.stringify(obj) + '\n');
const reply = (id, result) => send({ jsonrpc: '2.0', id, result });
const fail = (id, code, message) => send({ jsonrpc: '2.0', id, error: { code, message } });

export function handleMessage(msg, reportPath) {
  if (!msg || msg.jsonrpc !== '2.0' || typeof msg.method !== 'string') {
    if (msg && msg.id !== undefined) fail(msg.id, -32600, 'invalid request');
    return;
  }
  if (msg.id === undefined) return;
  const { id, method, params } = msg;
  if (method === 'initialize') {
    const raw = params?.protocolVersion;
    reply(id, { protocolVersion: typeof raw === 'string' && raw.length <= 32 ? raw : PROTOCOL,
      capabilities: { tools: {} }, serverInfo: { name: 'distributed-mcp', version: '0.1.0' } });
  } else if (method === 'tools/list') {
    reply(id, { tools: [{ name: 'distributed_status',
      description: 'Project numeric and boolean metrics from the startup lab report.',
      inputSchema: { type: 'object', properties: {}, additionalProperties: false } }] });
  } else if (method === 'tools/call') {
    if (params?.name !== 'distributed_status') return fail(id, -32602, 'unknown tool');
    try { reply(id, { content: [{ type: 'text', text: JSON.stringify(readReport(reportPath)) }] }); }
    catch { reply(id, { content: [{ type: 'text', text: '{"error":"unavailable"}' }], isError: true }); }
  } else fail(id, -32601, 'method not found');
}

function serve(reportPath) {
  let buf = '';
  process.stdin.setEncoding('utf8');

  process.stdin.on('data', chunk => {
    buf += chunk;
    if (buf.length > MAX_MSG * 2) { buf = ''; fail(null, -32700, 'parse error'); return; }
    for (;;) {
      const n = buf.indexOf('\n');
      if (n < 0) break;
      const line = buf.slice(0, n).trim();
      buf = buf.slice(n + 1);
      if (!line) continue;
      if (line.length > MAX_MSG) { fail(null, -32700, 'parse error'); continue; }
      try { handleMessage(JSON.parse(line), reportPath); }
      catch { fail(null, -32700, 'parse error'); }
    }
  });
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  if (!process.argv[2]) { process.stderr.write('report path required\n'); process.exit(1); }
  serve(process.argv[2]);
}
