import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { projectReport } from './distributed-mcp.mjs';

const server = fileURLToPath(new URL('./distributed-mcp.mjs', import.meta.url));
const synthetic = {
  cpu: 'Secret CPU', platform: 'darwin', revision: 'deadbeef', dirty: true, rust: 'rustc 1.0',
  mode: 'synthetic-local', seed: 42, wasm: 'abc123', matchId: 'lab', ticket: 'secret',
  fixtures: [{ limit: 5, cut: 2, snapshotBytes: 16, views: 2, trace: 'ffff', parity: true }],
  browser: { chrome: 'Chrome/1', contexts: 2, workers: 2, rtc: 'loopback', cut: 2, replayed: 3,
    parity: true, revoked: true,
    transport: { protocol: 1, encoding: 'protobuf', routes: ['wt', 'ws', 'fallback', 'evil'] } },
  load: { seconds: 60, tickHz: 60, ticks: 3600, wallUs: 10, rss: 20, cpu: { user: 1, system: 2 },
    cases: [{ players: 2, ticks: 3600, inputs: 7200, egress: 9, misses: 0, snapshotBytes: 8,
      replaceUs: 3, tickUs: { count: 4, p50: 1, p95: 2, p99: 3 }, p50: 1, p95: 2, p99: 3,
      rss: 20, cpu: { user: 1, system: 2 }, secret: 'nope' }] },
  resident: { route: 'tcp-loopback', workers: 2, ticks: 120,
    cases: [{ actors: 100, linkedGroups: 1, fullBytes: 9, residentBytes: 3, fullUs: 8,
      residentUs: 4, parity: true }] },
};

test('projectReport keeps numeric metrics, allowlisted routes, and drops raw text', () => {
  const out = projectReport(synthetic);
  assert.equal(out.seed, 42);
  assert.equal(out.parity, true);
  assert.deepEqual(out.routes, ['wt', 'ws', 'fallback']);
  assert.equal(out.browser.parity, true);
  assert.equal(out.load.cases[0].players, 2);
  assert.equal(out.resident.cases[0].actors, 100);
  const dumped = JSON.stringify(out);
  for (const leak of ['Secret CPU', 'deadbeef', 'abc123', 'Chrome/1', 'protobuf', 'ffff',
    'secret', 'evil', 'darwin', 'synthetic-local', 'loopback', 'lab', 'nope', 'tcp-loopback'])
    assert.equal(dumped.includes(leak), false, leak);
});

function rpc(child, payload) {
  return new Promise((resolve, reject) => {
    let buf = '';
    const onData = chunk => {
      buf += chunk;
      const n = buf.indexOf('\n');
      if (n < 0) return;
      child.stdout.off('data', onData);
      try { resolve(JSON.parse(buf.slice(0, n))); } catch (err) { reject(err); }
    };
    child.stdout.on('data', onData);
    child.stdin.write(JSON.stringify(payload) + '\n');
  });
}

test('stdio MCP initialize, list and call use only the startup report', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'distributed-mcp-'));
  const path = join(dir, 'report.json');
  writeFileSync(path, JSON.stringify(synthetic));
  const child = spawn(process.execPath, [server, path], { stdio: ['pipe', 'pipe', 'pipe'] });
  try {
    const init = await rpc(child, { jsonrpc: '2.0', id: 1, method: 'initialize',
      params: { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 't', version: '0' } } });
    assert.equal(init.result.serverInfo.name, 'distributed-mcp');
    child.stdin.write(JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }) + '\n');
    const list = await rpc(child, { jsonrpc: '2.0', id: 2, method: 'tools/list' });
    assert.deepEqual(list.result.tools.map(t => t.name), ['distributed_status']);
    const call = await rpc(child, { jsonrpc: '2.0', id: 3, method: 'tools/call',
      params: { name: 'distributed_status', arguments: { path: '/etc/passwd' } } });
    const body = JSON.parse(call.result.content[0].text);
    assert.equal(body.seed, 42);
    assert.deepEqual(body.routes, ['wt', 'ws', 'fallback']);
    assert.equal(JSON.stringify(body).includes('deadbeef'), false);
    const unknown = await rpc(child, { jsonrpc: '2.0', id: 4, method: 'tools/call',
      params: { name: 'run_command', arguments: { cmd: 'id' } } });
    assert.equal(unknown.error.code, -32602);
  } finally { child.kill(); rmSync(dir, { recursive: true, force: true }); }
});
