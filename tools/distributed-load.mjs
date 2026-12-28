// In-memory Wasm host replay load. Simulated 60 Hz; no sockets or polling.
import assert from 'node:assert/strict';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { hostSession } from '../sdk/browser/host-session.js';
import { WireCodec } from '../sdk/browser/match-v1.js';

const CASES = [2, 4, 8, 16, 32];
const TICK_US = 1e6 / 60;

function stats(samples) {
  const sorted = samples.slice().sort((a, b) => a - b);
  const at = p => sorted[Math.min(sorted.length - 1, Math.max(0, Math.ceil(p / 100 * sorted.length) - 1))];
  return { count: sorted.length, p50: at(50), p95: at(95), p99: at(99) };
}
function elapsedUs(start) {
  return Number(process.hrtime.bigint() - start) / 1e3;
}

export function runLoad({ module, assignment, seconds } = {}) {
  assert.equal(typeof assignment, 'function', 'assignment');
  assert.ok(module instanceof WebAssembly.Module, 'WebAssembly.Module');
  assert.ok(Number.isSafeInteger(seconds) && seconds >= 1 && seconds <= 3600, 'seconds');
  const ticks = seconds * 60, cut = ticks / 2;
  const cases = [];
  let peakRss = process.memoryUsage().rss;
  const cpuAll = process.cpuUsage();
  const wall = process.hrtime.bigint();
  for (const players of CASES) {
    const options = assignment(ticks, players);
    assert.equal(options.players, players);
    assert.equal(options.tickHz, 60);
    assert.equal(options.config.limit, ticks);
    const seats = Array.from({ length: players }, () => new WireCodec());
    let host = hostSession(module, options);
    const samples = [];
    let egress = 0, inputs = 0, misses = 0, replaceUs = 0, snapshotBytes = 0;
    const cpu = process.cpuUsage();
    function sync() {
      const opened = host.open();
      assert.equal(opened.length, players);
      opened.forEach(([schema, state], seat) => {
        assert.equal(seats[seat].decode(schema).release, options.release);
        assert.equal(seats[seat].decode(state).view.seat, seat);
        egress += schema.byteLength + state.byteLength;
      });
    }
    sync();
    for (let tick = 1; tick <= ticks; tick++) {
      const now = Math.floor(tick * 1e6 / options.tickHz);
      const t0 = process.hrtime.bigint();
      const commands = new Array(players);
      for (let seat = 0; seat < players; seat++) {
        commands[seat] = { seat, bytes: seats[seat].encode({
          type: 'input', seq: tick, payload: { x: (tick * 17 + seat) >>> 0 },
        }) };
      }
      const out = host.step(now, commands, tick % 3 === 0);
      for (let seat = 0; seat < players; seat++) {
        assert.equal(out.cursors[seat], tick);
        inputs++;
      }
      if (tick % 3 === 0 || out.terminal.length) {
        assert.equal(out.frames.length, players);
        for (let seat = 0; seat < players; seat++) {
          const view = seats[seat].decode(out.frames[seat]).view;
          assert.equal(view.seat, seat);
          assert.equal(view.tick, tick);
          egress += out.frames[seat].byteLength;
        }
      } else assert.equal(out.frames.length, 0);
      for (const frame of out.terminal) egress += frame.byteLength;
      if (out.terminal.length) seats.forEach((codec, seat) => codec.decode(out.terminal[seat]));
      const cost = elapsedUs(t0);
      samples.push(cost);
      if (cost > TICK_US) misses++;
      peakRss = Math.max(peakRss, process.memoryUsage().rss);
      if (tick === cut) {
        const r0 = process.hrtime.bigint();
        const image = host.snapshot();
        snapshotBytes = image.byteLength;
        host = hostSession(module, { ...options, generation: options.generation + 1 }, {
          fromGeneration: options.generation, bytes: image,
        });
        sync();
        replaceUs = elapsedUs(r0);
        assert.equal(host.tick, cut);
        assert.equal(host.clockUs, now);
        peakRss = Math.max(peakRss, process.memoryUsage().rss);
      }
    }
    assert.equal(host.tick, ticks);
    assert.equal(inputs, players * ticks);
    assert.ok(snapshotBytes > 0);
    const used = process.cpuUsage(cpu);
    const tickUs = stats(samples);
    cases.push({
      players, ticks, inputs, egress, misses, snapshotBytes, replaceUs, tickUs,
      p50: tickUs.p50, p95: tickUs.p95, p99: tickUs.p99,
      rss: process.memoryUsage().rss,
      cpu: { user: used.user, system: used.system },
    });
  }
  const used = process.cpuUsage(cpuAll);
  const result = {
    seconds, tickHz: 60, ticks, cases,
    wallUs: elapsedUs(wall), rss: peakRss,
    cpu: { user: used.user, system: used.system },
  };
  JSON.stringify(result);
  return result;
}

function rejects(args, pattern) {
  assert.throws(() => runLoad(args), pattern);
}

// Focused argument checks. Lab import stays silent; run this file directly to execute.
if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  assert.deepEqual(stats([5, 1, 4, 2, 3]), { count: 5, p50: 3, p95: 5, p99: 5 });
  const wasm = new WebAssembly.Module(Uint8Array.of(0, 97, 115, 109, 1, 0, 0, 0));
  const assignment = (limit, players) => ({ limit, players });
  rejects({}, /assignment/);
  rejects({ assignment, seconds: 1 }, /WebAssembly.Module/);
  rejects({ module: {}, assignment, seconds: 1 }, /WebAssembly.Module/);
  rejects({ module: wasm, assignment, seconds: 0 }, /seconds/);
  rejects({ module: wasm, assignment, seconds: -1 }, /seconds/);
  rejects({ module: wasm, assignment, seconds: 3601 }, /seconds/);
  rejects({ module: wasm, assignment, seconds: 1.5 }, /seconds/);
  rejects({ module: wasm, assignment }, /seconds/);
}
