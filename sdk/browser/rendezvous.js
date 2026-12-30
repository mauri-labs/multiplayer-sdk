import {GRID_SCHEMA} from './grid.js'
// A one-shot, ticket-bound introduction. The broker multiplexes transport
// envelopes, never owns a simulation, and drops out after direct admission.
import {createPeerLink} from './peer-link.js'
import {peerRoom} from './peer-room.js'
import {WireCodec,PROTOBUF} from './match-v1.js'

const utf8=new TextEncoder()
const noop=()=>{}
const uuid=/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/
const QUALITY_SAMPLES=3
const QUALITY_BUDGET=1000
const QUALITY_MISSING=100
const QUALITY_MARGIN=25
function monoMs(){
  return typeof performance==='object'&&typeof performance.now==='function'?performance.now():Date.now()
}
function isQualityText(text){return typeof text==='string'&&text.startsWith('quality:')}
function parseProbe(text){
  if(!isQualityText(text))return null
  const parts=text.slice(8).split(':')
  if(parts.length!==3)return null
  const kind=parts[0]==='q'||parts[0]==='a'?parts[0]:null
  const path=parts[1]==='d'||parts[1]==='r'?parts[1]:null
  if(!kind||!path||parts[2].length!==1)return null
  const index=parts[2].charCodeAt(0)-48
  if(index<0||index>=QUALITY_SAMPLES)return null
  return {kind,path,index}
}
function formatProbe(kind,path,index){return 'quality:'+kind+':'+path+':'+index}
function qualityScore(samples){
  const values=[]
  for(const sample of samples)if(sample!=null)values.push(sample)
  if(!values.length)return Infinity
  values.sort((a,b)=>a-b)
  const median=values[values.length>>1]
  const spread=Math.floor((values[values.length-1]-values[0])/2)
  return median+spread+QUALITY_MISSING*(QUALITY_SAMPLES-values.length)
}
function preferDirect(direct,relay,relayAllowed){
  if(!relayAllowed)return true
  let relayCount=0
  for(const sample of relay)if(sample!=null)relayCount++
  if(relayCount<2)return true
  const relayScore=qualityScore(relay)
  const directScore=qualityScore(direct)
  if(relayScore===Infinity)return true
  if(directScore===Infinity)return false
  return relayScore+QUALITY_MARGIN>=directScore
}
function rtcPayload(text){
  return JSON.parse(text.slice(4))
}
function helloVerdict(id,count,began,edge,code){
  if(!id||id>=count||!edge)return 'reject'
  if(edge.hello)return 'duplicate'
  if(began||(code!=='direct'&&code!=='auto'&&code!=='auto-relay'))return 'reject'
  return 'accept'
}
function blankEdge(extra){
  return {
    hello:null,relay:false,route:'waiting',rtc:null,localReady:false,remoteReady:false,
    qualityCapable:false,qualityStarted:false,qualityDecided:false,qualityTimer:null,
    qualitySent:{d:[null,null,null],r:[null,null,null]},
    qualityRtt:{d:[null,null,null],r:[null,null,null]},
    qualityEcho:{d:[false,false,false],r:[false,false,false]},
    ...extra
  }
}
export function connectRoom({url,count,room,ticket,release,creator=false,iceServers=[],onRoute=noop,allowRelay}){
  const target=new URL(url)
  if((target.protocol!=='wss:' && !(target.protocol==='ws:' && target.hostname==='127.0.0.1'))||
    target.search||target.hash||target.username||target.password||!uuid.test(room)||!uuid.test(ticket)||
    !Number.isInteger(count)||count<2||count>8||!release)throw Error('Invalid introduction')
  if(allowRelay!==undefined&&allowRelay!==true&&allowRelay!==false)throw Error('Invalid introduction')
  const cascade=allowRelay===true||allowRelay===false
  const grants=creator?Array.from({length:count},()=>crypto.randomUUID()):null
  const wire=new WireCodec()
  wire.encode({type:'schema',matchId:room,release,wireSchema:GRID_SCHEMA})
  let local,host,slot,rtc,phase='register',timer,detached=false,disconnected=false
  const peers=new Map()
  const edges=new Map()
  let roomRelay=false,began=false
  const channel=new WebSocket(target.href,[PROTOBUF])
  channel.binaryType='arraybuffer'
  const socket={protocol:PROTOBUF,readyState:0,binaryType:'arraybuffer',
    get bufferedAmount(){return phase==='direct'?0:channel.bufferedAmount},
    send(bytes){
      if(socket.readyState!==1)throw Error('Not admitted')
      if(creator)queueMicrotask(()=>local?.receive(bytes))
      else if(!forward(slot,bytes))finish()
    },
    close:finish
  }
  const registration=setTimeout(finish,12000)
  function qualityFrame(text){return wire.encode({type:'signal',signal:text})}
  function signalFramePrefix(bytes){
    return bytes.byteLength>=2&&bytes[0]===0x08&&bytes[1]===8
  }
  function qualityText(bytes){
    if(!signalFramePrefix(bytes))return null
    try{
      const message=wire.decode(bytes)
      if(message.type==='signal'&&isQualityText(message.signal))return message.signal
    }catch{}
    return null
  }
  function finish(){
    if(socket.readyState===3)return
    socket.readyState=3
    clearTimeout(registration)
    clearTimeout(timer)
    phase='closed'
    rtc?.close()
    for(const edge of edges.values()){
      clearTimeout(edge.timer)
      clearTimeout(edge.qualityTimer)
      edge.rtc?.close()
    }
    host?.stop()
    channel.close()
    socket.onclose?.()
  }
  function open(){
    if(socket.readyState!==0)return
    clearTimeout(registration)
    socket.readyState=1
    socket.onopen?.()
  }
  function incoming(bytes){
    const data=Uint8Array.from(bytes).buffer
    queueMicrotask(()=>{if(socket.readyState===1)socket.onmessage?.({data})})
    return true
  }
  function route(kind,index,bytes=new Uint8Array()){
    if(channel.readyState!==1||bytes.byteLength>16384||channel.bufferedAmount>512*1024)return false
    const packet=new Uint8Array(2+bytes.byteLength)
    packet.set([kind,index])
    packet.set(new Uint8Array(bytes.buffer??bytes,bytes.byteOffset??0,bytes.byteLength),2)
    channel.send(packet)
    return true
  }
  function relayOk(){return cascade?roomRelay:true}
  function edgeOf(id){return cascade?edges.get(id):null}
  function forward(id,bytes){
    const edge=edgeOf(id)
    if(cascade){
      if(edge?.route==='direct')return edge.rtc?.send(bytes)===true
      if(edge?.route==='relay'&&relayOk())return route(4,id,bytes)
      return false
    }
    return phase==='direct'?rtc.send(bytes):route(4,id,bytes)
  }
  function attach(id){
    const p=host.attach({local:false,send:bytes=>forward(id,bytes),close(){
      peers.delete(id)
      if(!detached)route(6,id)
    }})
    peers.set(id,p)
  }
  function signal(text,id=slot){
    if(!route(5,id,wire.encode({type:'signal',signal:text})))finish()
  }
  function dropSlot(id){
    const edge=edges.get(id)
    if(edge){
      clearTimeout(edge.timer)
      clearTimeout(edge.qualityTimer)
      edge.qualityTimer=null
      edge.route='closed'
      edge.rtc?.close()
      edges.delete(id)
    }
    const p=peers.get(id)
    peers.delete(id)
    p?.detach()
  }
  function settled(){
    if(!creator||!cascade||!began)return
    for(let id=1;id<count;id++){
      const edge=edges.get(id)
      if(!edge||(edge.route!=='direct'&&edge.route!=='relay'))return
    }
    clearTimeout(timer)
    let allDirect=true
    for(const edge of edges.values())if(edge.route!=='direct')allDirect=false
    phase=allDirect?'direct':'relay'
    if(allDirect)detached=true
    onRoute(phase)
    if(allDirect&&!disconnected)channel.close()
  }
  function commit(mode,id=slot){
    if(cascade){
      const edge=edges.get(id)
      if(!edge||edge.route!=='negotiating')return
      clearTimeout(edge.timer)
      clearTimeout(edge.qualityTimer)
      edge.qualityTimer=null
      if(!creator)clearTimeout(timer)
      edge.route=mode
      if(mode==='direct'&&!creator)detached=true
      if(mode==='relay'){
        const link=edge.rtc
        edge.rtc=null
        link?.close()
      }
      if(creator){
        attach(id)
        signal(mode,id)
        settled()
      }else{
        phase=mode
        open()
        onRoute(mode)
        if(mode==='direct')channel.close()
      }
      return
    }
    if(phase!=='negotiating')return
    clearTimeout(timer)
    phase=mode
    if(mode==='direct')detached=true
    if(mode==='relay')rtc?.close()
    if(creator){
      attach(slot)
      signal(mode)
    }else open()
    onRoute(mode)
    if(mode==='direct'){
      // The host discards its introduction socket after the guest sends
      // the first authenticated frame over the reliable data channel.
      if(!creator)channel.close()
    }
  }
  let localReady=false,remoteReady=false
  function fallback(id=slot){
    if(cascade){
      const edge=edges.get(id)
      if(!edge||edge.route==='closed'||edge.route==='relay')return
      if(edge.route==='direct'){
        if(count===2)return finish()
        return creator?dropSlot(id):finish()
      }
      if(edge.route!=='negotiating')return
      clearTimeout(edge.qualityTimer)
      edge.qualityTimer=null
      if(!relayOk())return finish()
      if(creator)commit('relay',id)
      else signal('fallback',id)
      return
    }
    if(phase==='direct')return finish()
    if(phase!=='negotiating')return
    if(creator)commit('relay')
    else signal('fallback')
  }
  function echoes(edge){
    let n=0
    for(const path of ['d','r'])for(const sample of edge.qualityRtt[path])if(sample!=null)n++
    return n
  }
  function decideQuality(id){
    const edge=edges.get(id)
    if(!edge||edge.route!=='negotiating'||!edge.qualityStarted||edge.qualityDecided)return
    edge.qualityDecided=true
    clearTimeout(edge.qualityTimer)
    edge.qualityTimer=null
    commit(preferDirect(edge.qualityRtt.d,edge.qualityRtt.r,relayOk())?'direct':'relay',id)
  }
  function maybeDecide(id){
    const edge=edges.get(id)
    if(!edge||!edge.qualityStarted||edge.qualityDecided)return
    if(echoes(edge)===QUALITY_SAMPLES*2)decideQuality(id)
  }
  function startQuality(id){
    const edge=edges.get(id)
    if(!edge||edge.qualityStarted||edge.qualityDecided||edge.route!=='negotiating')return
    edge.qualityStarted=true
    edge.qualityTimer=setTimeout(()=>decideQuality(id),QUALITY_BUDGET)
    for(let index=0;index<QUALITY_SAMPLES;index++){
      const direct=formatProbe('q','d',index)
      edge.qualitySent.d[index]=monoMs()
      if(edge.rtc?.send(qualityFrame(direct))!==true)edge.qualitySent.d[index]=null
      const relay=formatProbe('q','r',index)
      edge.qualitySent.r[index]=monoMs()
      signal(relay,id)
    }
    maybeDecide(id)
  }
  function hostReady(id){
    const edge=edges.get(id)
    if(!edge||edge.route!=='negotiating'||!edge.localReady||!edge.remoteReady)return
    if(relayOk()&&edge.qualityCapable)startQuality(id)
    else commit('direct',id)
  }
  function noteAnswer(edge,path,index){
    if(!edge.qualityStarted||edge.qualityDecided)return
    if(edge.qualityRtt[path][index]!=null)return
    const sent=edge.qualitySent[path][index]
    if(sent==null)return
    const dt=monoMs()-sent
    edge.qualityRtt[path][index]=!Number.isFinite(dt)||dt<0?0:Math.min(0xffffffff,Math.floor(dt))
  }
  function guestEcho(edge,text,source,id){
    const probe=parseProbe(text)
    if(!probe||probe.kind!=='q'||probe.path!==source)return true
    if(edge.qualityEcho[source][probe.index])return true
    edge.qualityEcho[source][probe.index]=true
    const answer=formatProbe('a',probe.path,probe.index)
    if(source==='d')edge.rtc?.send(qualityFrame(answer))
    else signal(answer,id)
    return true
  }
  function takeQuality(edge,text,source,id){
    if(!isQualityText(text))return false
    if(edge.route!=='negotiating')return true
    if(creator){
      const probe=parseProbe(text)
      if(probe&&probe.kind==='a'&&probe.path===source){
        noteAnswer(edge,source,probe.index)
        maybeDecide(id)
      }
      return true
    }
    return guestEcho(edge,text,source,id)
  }
  function negotiate(id=slot){
    if(cascade){
      const edge=edges.get(id)
      if(!edge||edge.route==='negotiating')return
      edge.route='negotiating'
      edge.localReady=false
      edge.remoteReady=false
      try{
        edge.rtc=createPeerLink({initiator:creator,iceServers,relayOnly:false,
          authorize:()=>edge.route==='negotiating'||edge.route==='direct',
          signal:body=>{
            if(edge.route!=='negotiating')return
            const payload=!creator&&relayOk()&&body?.description?.type==='answer'
              ?{...body,qualityV1:true}
              :body
            signal('rtc:'+JSON.stringify(payload),id)
          },
          onOpen(){
            edge.localReady=true
            if(!creator)signal('ready',id)
            else hostReady(id)
          },
          onFrame(bytes){
            const text=qualityText(bytes)
            if(text)return takeQuality(edge,text,'d',id)
            if(edge.route!=='direct')return finish()
            if(creator){
              if(phase==='direct'&&!disconnected)channel.close()
              peers.get(id)?.receive(bytes)
            }else incoming(bytes)
          },
          onClose:()=>fallback(id)})
        edge.rtc.start().catch(()=>fallback(id))
      }catch{fallback(id)}
      return
    }
    phase='negotiating'
    if(creator)timer=setTimeout(fallback,6500)
    try{
      rtc=createPeerLink({initiator:creator,iceServers,relayOnly:false,
        authorize:()=>phase==='negotiating'||phase==='direct',
        signal:body=>{if(phase==='negotiating')signal('rtc:'+JSON.stringify(body))},
        onOpen(){
          localReady=true
          if(!creator)signal('ready')
          else if(remoteReady)commit('direct')
        },
        onFrame(bytes){
          if(phase!=='direct')return finish()
          if(creator){if(!disconnected)channel.close();peers.get(slot)?.receive(bytes)}
          else incoming(bytes)
        },
        onClose:fallback})
      rtc.start().catch(fallback)
    }catch{fallback()}
  }
  function hostFallback(){
    if(!cascade||!creator)return
    for(const [id,edge] of edges){
      if(edge.route==='negotiating')fallback(id)
    }
  }
  function beginCascade(){
    if(!creator||began)return
    for(let id=1;id<count;id++)if(!edges.get(id)?.hello)return
    began=true
    roomRelay=allowRelay===true
    for(const edge of edges.values())if(!edge.relay)roomRelay=false
    const start=roomRelay?'cascade:start:auto-relay':'cascade:start:direct'
    phase='negotiating'
    timer=setTimeout(hostFallback,6500)
    for(let id=1;id<count;id++){
      signal(start,id)
      negotiate(id)
    }
  }
  function control(bytes){
    if(phase!=='negotiating')return
    const {type,signal:text}=wire.decode(bytes)
    if(type!=='signal'||typeof text!=='string')return finish()
    if(text.startsWith('rtc:')){
      rtc?.receive(JSON.parse(text.slice(4))).catch(fallback)
    }else if(creator && text==='ready'){
      remoteReady=true
      if(localReady)commit('direct')
    }else if(creator && text==='fallback')fallback()
    else if(!creator && (text==='relay'||(text==='direct'&&localReady)))commit(text)
    else finish()
  }
  function cascadeControl(id,bytes){
    const {type,signal:text}=wire.decode(bytes)
    if(type!=='signal'||typeof text!=='string')return finish()
    if(creator){
      const edge=edges.get(id)
      if(!edge)return finish()
      if(text.startsWith('cascade:hello:')){
        const code=text.slice(14)
        const verdict=helloVerdict(id,count,began,edge,code)
        if(verdict==='duplicate'){
          beginCascade()
          return
        }
        if(verdict!=='accept'){
          if(began){
            dropSlot(id)
            if(!detached)route(6,id)
            return
          }
          return finish()
        }
        edge.hello=code
        edge.relay=code==='auto-relay'
        return beginCascade()
      }
      if(edge.route==='direct'||edge.route==='relay')return
      if(edge.route!=='negotiating')return finish()
      if(text.startsWith('rtc:')){
        const body=rtcPayload(text)
        if(body?.qualityV1===true&&body?.description?.type==='answer')edge.qualityCapable=true
        edge.rtc?.receive(body).catch(err=>{
          const message=err&&String(err.message||err)
          if(message&&message.includes('overflow'))return finish()
          fallback(id)
        })
      }else if(text==='ready'){
        edge.remoteReady=true
        hostReady(id)
      }else if(text==='fallback')fallback(id)
      else if(takeQuality(edge,text,'r',id)){}
      else finish()
      return
    }
    if(slot!==id)return finish()
    if(text.startsWith('cascade:start:')){
      if(began)return finish()
      const mode=text.slice(14)
      if(mode==='auto-relay'){
        if(allowRelay!==true)return finish()
        roomRelay=true
      }else if(mode==='direct')roomRelay=false
      else return finish()
      began=true
      clearTimeout(registration)
      timer=setTimeout(()=>fallback(slot),6500)
      negotiate(slot)
      return
    }
    const edge=edges.get(slot)
    if(!edge)return finish()
    if(edge.route==='direct'||edge.route==='relay')return
    if(edge.route!=='negotiating')return finish()
    if(text.startsWith('rtc:')){
      edge.rtc?.receive(rtcPayload(text)).catch(()=>fallback(slot))
    }else if(text==='direct'&&edge.localReady)commit('direct',slot)
    else if(text==='relay'){
      if(!roomRelay)return finish()
      commit('relay',slot)
    }else if(takeQuality(edge,text,'r',slot)){}
    else finish()
  }
  channel.onopen=()=>{
    if(channel.protocol!==PROTOBUF||!route(creator?1:2,0,utf8.encode(count+'.'+ticket)))finish()
  }
  channel.onerror=()=>{if(!detached)finish()}
  channel.onclose=()=>{disconnected=true;if(!detached)finish()}
  channel.onmessage=({data})=>{
    try{
      if(detached||socket.readyState===3)return
      if(!(data instanceof ArrayBuffer)||data.byteLength<2||data.byteLength>16386)return finish()
      const [kind,id]=new Uint8Array(data,0,2)
      const bytes=new Uint8Array(data,2)
      if(kind===3 && id===0 && creator && !host){
        host=peerRoom({count,room,tickets:grants,sharedTicket:ticket,release,
          cascadeMode:cascade?()=>[...edges.values()].every(edge=>edge.route==='direct')?'wan':null:undefined,
          onStart(){if(!detached)route(7,0)},onEnd:finish})
        local=host.attach({local:true,send:incoming,close:finish})
        phase='waiting'
        return open()
      }
      if(!id||id>=count||(!creator&&slot&&slot!==id))return finish()
      if(kind===3){
        if((creator&&!host)||peers.has(id)||edges.has(id)||(!creator&&slot))return finish()
        if(cascade&&creator&&began){
          if(!detached)route(6,id)
          return
        }
        slot=id
        if(cascade){
          if(creator){
            edges.set(id,blankEdge({}))
            return
          }
          edges.set(id,blankEdge({hello:allowRelay===true?'auto-relay':'direct',relay:allowRelay===true}))
          signal(allowRelay===true?'cascade:hello:auto-relay':'cascade:hello:direct',id)
          return
        }
        if(count===2)return negotiate()
        phase='relay'
        return creator?attach(id):open()
      }
      if(kind===6){
        if(!creator)return finish()
        if(cascade){
          const edge=edges.get(id)
          if(edge?.route==='direct')return
          if(count===2)return finish()
          if(edge&&(edge.route==='waiting'||edge.route==='negotiating')&&began)return finish()
          return dropSlot(id)
        }
        if(count===2)return finish()
        const p=peers.get(id)
        peers.delete(id)
        return p?.detach()
      }
      if(kind===5){
        if(cascade){
          if(creator? !edges.has(id):slot!==id)return finish()
          return cascadeControl(id,bytes)
        }
        if(count===2 && slot===id)return control(bytes)
      }
      if(kind!==4)return finish()
      if(cascade){
        if(!relayOk())return finish()
        if(creator){
          if(edges.get(id)?.route!=='relay')return finish()
          return peers.get(id)?.receive(bytes)
        }
        if(phase!=='relay')return finish()
        return incoming(bytes)
      }
      if(phase!=='relay')return finish()
      if(creator)peers.get(id)?.receive(bytes)
      else incoming(bytes)
    }catch{finish()}
  }
  return {socket,grant:creator?grants[0]:ticket}
}
