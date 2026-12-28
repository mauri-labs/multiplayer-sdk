// Two isolated Chrome contexts. Only the trusted lab bridge carries signaling,
// assignment and recovery bytes. Input and state use the actual data channels.
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';

export async function runBrowser(root, bytes, assignment, policy, trace) {
  const { chromium } = createRequire(import.meta.url)(process.env.PLAYWRIGHT_CORE || 'playwright-core');
  const browser = await chromium.launch({channel:'chrome', args:['--disable-background-networking']});
  try {
    const pages = await Promise.all([browser.newPage(), browser.newPage()]);
    const deadline = setTimeout(() => browser.close(), 45000);
    deadline.unref();
    const errors = [];
    for (const [i,page] of pages.entries()) {
      page.on('pageerror', e => errors.push(e.message));
      await page.route('**/*', r => {
        const {origin,pathname} = new URL(r.request().url());
        if (origin !== 'http://localhost') return r.abort();
        if (pathname === '/') return r.fulfill({contentType:'text/html',body:'<!doctype html><title>SDK lab</title>'});
        if (pathname === '/fixture.wasm') return r.fulfill({contentType:'application/wasm',body:bytes});
        if (!/^\/[a-z0-9-]+\.js$/.test(pathname)) return r.abort();
        return r.fulfill({contentType:'text/javascript',body:readFileSync(root+'sdk/browser'+pathname)});
      });
      await page.exposeFunction('signalPeer', msg =>
        pages[1-i].evaluate(m => window.link.receive(m), msg));
      await page.goto('http://localhost/');
      await page.evaluate(async ({assignment,policy,i}) => {
        const {createPeerLink,openPlayerHost} = await import('/distributed.js');
        const {WireCodec} = await import('/match-v1.js');
        const module = await WebAssembly.compileStreaming(fetch('/fixture.wasm'));
        const grant = new AbortController();
        window.spawn = (generation, restore, checkpointDigest) => openPlayerHost({module, policy, restore,
          assignment:{...assignment,generation,checkpointDigest}, signal:grant.signal,
          authorize: a => a.generation === generation && a.matchId === assignment.matchId});
        window.revoke = () => grant.abort();
        window.codec = new WireCodec();
        const queue = [], waiters = [];
        window.recv = () => queue.length ? Promise.resolve(queue.shift()) :
          new Promise(resolve => waiters.push(resolve));
        window.opened = new Promise(resolve => {
          window.link = createPeerLink({initiator:i===0, relayOnly:false, iceServers:[],
            signal: window.signalPeer, authorize:()=>!grant.signal.aborted, onOpen:resolve,
            onFrame(bytes,latest) {
              if (latest) throw Error('command on unreliable lane');
              if (waiters.length) waiters.shift()(bytes);
              else queue.push(bytes);
            }});
        });
      },{assignment,policy,i});
    }
    const [host,seat] = pages;
    const {checkTransport} = await import('./distributed-transport.mjs');
    const probe = await browser.newPage();
    const transport = await checkTransport(probe, root, assignment);
    await probe.close();
    await seat.evaluate(()=>window.link.start());
    await host.evaluate(()=>window.link.start());
    await Promise.all(pages.map(p=>p.evaluate(()=>window.opened)));
    await host.evaluate(async()=>{
      window.h=await spawn(1);
      const bad = await h.step(0,[{seat:1,bytes:Uint8Array.of(255)}]).then(()=>false,()=>true);
      if (!bad || (await h.step(0)).tick !== 0) throw Error('invalid input advanced host');
      const packets=h.initial.packets;
      packets[0].forEach(b=>codec.decode(b));
      for (const b of packets[1]) if (!link.send(b)) throw Error('initial backpressure');
    });
    await seat.evaluate(async()=>{codec.decode(await recv());codec.decode(await recv());});
    const views = [];
    for (const t of [1,2]) {
      if (t===2) await seat.evaluate(()=>{
        if (!link.send(codec.encode({type:'input',seq:1,payload:{x:34}}))) throw Error('input blocked');
      });
      const a=await host.evaluate(async t=>{
        const bytes=t===1?codec.encode({type:'input',seq:1,payload:{x:17}}):await recv();
        const out=await h.step(t*1000000,[{seat:t-1,bytes}]);
        if (!link.send(out.frames[1])) throw Error('view blocked');
        return codec.decode(out.frames[0]).view;
      },t);
      const b=await seat.evaluate(async()=>codec.decode(await recv()).view);
      views.push([a,b]);
    }
    const copy=await host.evaluate(async()=>Array.from(await h.snapshot()));
    await host.context().close();
    const digest = createHash("sha256").update(Uint8Array.from(copy)).digest("hex");
    const after=await seat.evaluate(async ({copy,digest})=>{
      const invalid = await spawn(2,{bytes:Uint8Array.of(1),fromGeneration:1},digest).then(()=>false,()=>true);
      if (!invalid) throw Error("unauthorized restore");
      const replacement=await spawn(2,{bytes:new Uint8Array(copy),fromGeneration:1},digest);
      replacement.initial.packets[1].forEach(b=>codec.decode(b));
      const views=[];
      let outcome;
      for (const t of [3,4,5]) {
        const bytes=codec.encode({type:'input',seq:Math.ceil(t/2),payload:{x:t*17}});
        const out=await replacement.step(t*1000000,[{seat:(t-1)%2,bytes}]);
        views.push(out.frames.map(b=>codec.decode(b).view));
        if (out.terminal.length) outcome=codec.decode(out.terminal[1]).result;
      }
      revoke();
      const rejected=await replacement.baseline(0).then(()=>false,()=>true);
      return {views,outcome,rejected};
    },{copy,digest});
    clearTimeout(deadline);
    assert.deepEqual(errors,[]);
    assert.deepEqual([...views,...after.views],trace.map(r=>r.views));
    assert.deepEqual(after.outcome,trace.at(-1).outcome);
    assert.equal(after.rejected,true);
    return {transport, chrome:browser.version(), contexts:2, workers:2, rtc:'loopback',
      cut:2, replayed:3, parity:true, revoked:true};
  } finally { await browser.close(); }
}
