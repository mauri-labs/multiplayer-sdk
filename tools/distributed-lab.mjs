// Run from a source checkout. Build only public synthetic rules, never load a
// supplied game or credentials. The manifest is the sole stdout record.
import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { arch, platform, cpus } from 'node:os';
import assert from 'node:assert/strict';
import { hostSession } from '../sdk/browser/host-session.js';
import { WireCodec } from '../sdk/browser/match-v1.js';
import { choosePlacement } from '../sdk/browser/placement.js';

const root = fileURLToPath(new URL('../', import.meta.url));
process.chdir(root);
function run(program, ...args) {
  const r = spawnSync(program, args, { encoding: 'utf8', maxBuffer: 4 << 20 });
  if (r.error) throw r.error;
  if (r.status !== 0) throw Error(r.stderr || program + ' failed');
  return r.stdout.trim();
}
const manifest = 'examples/host-fixture/Cargo.toml';
run('cargo', 'build', '--locked', '--release', '--manifest-path', manifest, '--target', 'wasm32-wasip2');
const dir = 'examples/host-fixture/target/lab';
run(process.execPath, 'sdk/browser/build-local.mjs',
  'examples/host-fixture/target/wasm32-wasip2/release/host_fixture.wasm', dir);
const bytes = readFileSync(dir + '/rules.wasm');
const mod = new WebAssembly.Module(bytes);
const digest = b => createHash('sha256').update(b).digest('hex');
const ref = run('cargo', 'run', '--locked', '--manifest-path', 'host/Cargo.toml',
  '--example', 'trace').split('\n').map(v => JSON.parse(v));
const wireSchema = {
  Input: { x: [1,'uint32'] },
  View: { tick: [1,'uint32'], value: [2,'uint32'], seat: [3,'uint32'], clock: [4,'uint32'] },
  Result: { score: [1,'uint32'] },
};
function assignment(limit, players = 2) {
  return { matchId:'lab', release:'fixture-1', players, seed:42, config:{limit},
    tickHz:limit === 5 ? 0 : 60, checkpointSchema:1, generation:1, wireSchema };
}
const policy = { mode:'player', compatible:true, ranked:false, hidden:false, official:false,
  distributable:true, consent:true, foreground:true, peerAvailable:true, relayRequired:false };
assert.equal(choosePlacement(policy).mode, 'player');
const report = { cpu:cpus()[0]?.model, platform:platform(), arch:arch(), node:process.version,
  revision:run('git','rev-parse','HEAD'), dirty:!!run('git','status','--porcelain'),
  rust:run('rustc','-V'), mode:'synthetic-local', seed:42, wasm:digest(bytes), fixtures:[] };
for (const { limit, trace } of ref) {
  const options = assignment(limit);
  const cut = limit === 5 ? 2 : 153;
  let host = hostSession(mod, options), image;
  const players = [new WireCodec(), new WireCodec()];
  function sync() {
    host.open().forEach(([schema, state], seat) => {
      assert.equal(players[seat].decode(schema).release, options.release);
      assert.equal(players[seat].decode(state).view.seat, seat);
    });
  }
  sync();
  const rows = [];
  for (let tick = 1; tick <= limit; tick++) {
    const seat = (tick-1)%2;
    const now = Math.floor(tick*1000000/(options.tickHz || 1));
    const encode = seq => players[seat].encode({type:'input',seq,payload:{x:tick*17}});
    const seq = Math.ceil(tick/2);
    if (tick === cut+1) {
      assert.throws(() => host.step(now,[{seat,bytes:encode(seq+1)}]),/gap/);
      assert.throws(() => host.step(now,[{seat,bytes:players[seat].encode({type:'leave'})}]));
    }
    const commands = [{seat,bytes:encode(seq)}];
    if (tick === cut+1) commands.push(commands[0]);
    const out = host.step(now, commands, !options.tickHz || tick%3 === 0);
    if (out.frames.length) {
      const views = out.frames.map((b,i) => players[i].decode(b).view);
      const outcome = out.terminal.length ? players[0].decode(out.terminal[0]).result : null;
      rows.push({tick, views, cursors:out.cursors, outcome});
    }
    if (tick === cut) {
      image = host.snapshot();
      const restore = { fromGeneration:1, bytes:image };
      const next = { ...options, generation:2 };
      assert.throws(() => hostSession(mod, options, restore));
      assert.throws(() => hostSession(mod, {...next, release:'other'}, restore));
      assert.throws(() => hostSession(mod, next, {...restore,bytes:image.slice(0,-1)}));
      host = hostSession(mod, next, restore);
      sync();
    }
  }
  assert.deepEqual(rows, trace);
  const expected = limit === 5 ? 'f74206f4fb10770384664321cdb5dd34f8b34c7c80516e0987aca2c9c1eab06a'
    : '7c4207e984bb7f67725a8015d4d1ee768e39e5ce8d482893044d8b67ac5cba73';
  assert.equal(digest(JSON.stringify(trace)),expected,'fixture trace changed');
  report.fixtures.push({limit, cut, generation:2, snapshotBytes:image.length, views:rows.length,
    trace:digest(JSON.stringify(trace)), parity:true});
}
// Restored one-shot deadlines must deliver the same timer as a direct input.
{
  const options = assignment(5), active = hostSession(mod, options);
  const reader = new WireCodec();
  active.open()[0].forEach(b => reader.decode(b));
  const input = (x,seq) => ({seat:0, bytes:reader.encode({type:'input',seq,payload:{x}})});
  const armed = active.step(1000, [input(0xffffffff,1)]);
  assert.equal(armed.schedule.wakeAtMs,11);
  const resumed = hostSession(mod,{...options,generation:2},{fromGeneration:1,bytes:active.snapshot()});
  resumed.open();
  assert.equal(resumed.step(10999).tick,1);
  const fired = resumed.step(11000);
  assert.equal(fired.tick,2);
  const reference = active.step(11000,[input(123,2)]);
  for (const i of [0,1]) assert.deepEqual(reader.decode(fired.frames[i]).view,
    reader.decode(reference.frames[i]).view);
  assert.equal(resumed.step(20000).tick,2);
  report.timerRestored = true;
}
report.resident = JSON.parse(run('cargo','run','--locked','--manifest-path','server/Cargo.toml',
  '--all-features','--example','resident_lab'));
if (process.argv.includes('--browser')) {
  run('cargo', 'build', '--locked', '--manifest-path','server/Cargo.toml',
    '--all-features','--example','match_loopback');
  const { runBrowser } = await import('./distributed-browser.mjs');
  report.browser = await runBrowser(root, bytes, assignment(5), policy, ref.find(f=>f.limit===5).trace);
}
if (process.argv.includes('--load')) {
  const { runLoad } = await import('./distributed-load.mjs');
  report.load = runLoad({module:mod, assignment, seconds:Number(process.argv[process.argv.indexOf('--load')+1])});
}
console.log(JSON.stringify(report,null,2));
