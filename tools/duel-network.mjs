// Run with node --experimental-test-module-mocks tools/duel-network.mjs.
// Only peer delivery and time are virtual. Both SDK sessions and codecs run.
import {mock} from 'node:test'
import assert from 'node:assert/strict'
import {WireCodec,PROTOBUF} from '../sdk/browser/match-v1.js'
let loss, fast, dropped, blocked
let now=0,n=0,out,inp,stop,peers=[],sockets=[],jobs=new Map()
function until(t) {
 while (true) {
  let first=Array.from(jobs).sort((a,b)=>a[1][0]-b[1][0])[0]
  if (!first || first[1][0]>t) break
  now=first[1][0]; jobs.delete(first[0]); first[1][1]()
 }
 now=t
}
mock.module('../sdk/browser/duel-peer.js',{namedExports:{createDuelPeer(opts){
  const i=opts.seat;peers[i]=opts
  return {async start(){opts.onOpen()},close(){},send(bytes,latest){
    let wait = i===0 ? Math.max(out,stop-now) : inp
    if (latest) {
      if ((fast++ * 37) % 100 < loss) { dropped++; return true }
      if (fast%7===0) wait+=40 // reordering
    } else if(i===1) wait = Math.max(wait, blocked-now)
    setTimeout(()=>peers[1-i].onFrame(bytes,latest),wait)
    return true
  }}
}}})
const {connectDuel,DUEL_SCHEMA}=await import('../sdk/browser/duel.js')
globalThis.RTCPeerConnection=class {}
globalThis.WebSocket=class {
  constructor(){sockets.push(this)}
  readyState=1;protocol=PROTOBUF;bufferedAmount=0;close(){}send(){}
}
Object.defineProperty(performance,'now',{value:()=>now})
globalThis.setTimeout=(fn,dt)=>{jobs.set(++n,[now+dt,fn]);return n}
globalThis.clearTimeout=id=>jobs.delete(id)

function scenario(rtt, percent) {
 jobs.clear();now=0; peers=[];sockets=[]; inp=out=rtt/2;stop=0;fast=dropped=0;loss=percent;blocked=0
 let steps=[[],[]],seen=0,closed=false,desync=false
 const sessions=[0,1].map(seat=>{
   const d=connectDuel({wsUrl:'ws://127.0.0.1:4287',matchId:'x',release:'r',ticket:'test',direct:true,
     onDesync:()=>{desync=true},onPeerInput:()=>seen++,onStep:({tick,a,b,ack})=>steps[seat].push({tick,a,b,ack}),onClose:()=>{closed=true}})
   const w=sockets[seat], c=new WireCodec()
   const emit=msg=>w.onmessage({data:c.encode({matchId:'x',...msg})})
   w.onopen();emit({type:'schema',release:'r',wireSchema:DUEL_SCHEMA})
   emit({type:'signal',signal:'seat',seat});d.ready()
   emit({type:'signal',signal:'host',seq:1,seat:0,tick:0})
   emit({type:'signal',signal:'direct'})
   emit({type:'signal',signal:'peer',seq:1,tick:0})
   return d
 })

 until(151); blocked=231+inp
 const drive=steer=>sessions[1].input({steer,gas:500,brake:0,hand:0})
 drive(900);until(161);drive(0)
 for(let i=0;i<72;i++) {
   until(250+i*17)
   drive(i%2?-450:450)
 }
 until(2050)
 assert(!closed);assert(seen);assert(steps[1].length>110)
 assert.deepEqual(steps[1],steps[0].slice(0,steps[1].length))
 const changes=steps[1].filter((s,i)=>s.ack[1]>(steps[1][i-1]?.ack[1]??0))
 assert.equal(changes.length,74)
 assert.equal(changes[0].b.steer,900)
 assert.equal(changes[1].tick,changes[0].tick+1)
 assert.equal(changes[1].b.steer,0)
 if(percent>0) assert(dropped>0)
 assert(sessions[0].digest(60,42))
 assert(sessions[1].digest(60,42))
 until(2200)
 assert(!closed && !desync)
 for(let i=1;i<=200;i++) drive(i)
 until(2550)
 assert(!closed)
 assert.equal(steps[1].at(-1).b.steer,200)
 assert(sessions[0].digest(120,1))
 assert(sessions[1].digest(120,2))
 until(2700)
 assert(desync && closed)
 sessions.forEach(d=>d.close())
}
for(const rtt of [0,10,50,120,250]) for(const percent of [0,1,5,10]) scenario(rtt,percent)
console.log("20 profiles passed, 74 input transitions per session, matching committed history")
