// Run a real Chrome -> SDK Rust match_stream exchange on loopback only.
// Keys and synthetic expected frames live in a private disposable directory.
import {spawn,execFileSync} from 'node:child_process';
import {createInterface} from 'node:readline';
import {mkdtempSync,readFileSync,rmSync,writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {X509Certificate,createHash,generateKeyPairSync} from 'node:crypto';
import {once} from 'node:events';
import assert from 'node:assert/strict';
import {WireCodec} from '../sdk/browser/match-v1.js';

export async function checkTransport(page, root, {wireSchema, matchId, release}) {
  const dir=mkdtempSync(join(tmpdir(),'match-lab-'));
  let child;
  try {
    const cert=join(dir,'cert.pem'), key=join(dir,'key.pem'), expected=join(dir,'fixture.json');
    const {privateKey}=generateKeyPairSync('ec',{namedCurve:'prime256v1'});
    writeFileSync(key,privateKey.export({format:'pem',type:'pkcs8'}),{mode:0o600});
    const config=join(dir,'req.cnf');
    writeFileSync(config,'[req]\ndistinguished_name=dn\nx509_extensions=ext\n[dn]\n[ext]\nsubjectAltName=IP:127.0.0.1,DNS:localhost\n');
    execFileSync('openssl',['req','-config',config,'-new','-x509','-key',key,'-days','2','-subj','/CN=localhost','-out',cert],{stdio:'pipe'});
    const wtPin=createHash('sha256').update(new X509Certificate(readFileSync(cert)).raw).digest('base64');
    const codec=new WireCodec();
    const frames=[
      {type:'auth',ticket:'fixture',protocol:1},
      {type:'schema',matchId,release,wireSchema},
      {type:'state',matchId,tick:1,processedAck:0,view:{tick:1,seat:0,value:11,clock:1}},
      {type:'input',seq:1,payload:{x:17}},
      {type:'finished',matchId,status:'finished',result:{score:17}},
    ];
    writeFileSync(expected,JSON.stringify(frames.map(f=>Array.from(codec.encode(f)))));
    child=spawn(join(root,'server/target/debug/examples/match_loopback'),[cert,key,expected],
      {stdio:['ignore','pipe','inherit']});
    const lines=createInterface({input:child.stdout})[Symbol.asyncIterator]();
    const port=Number((await lines.next()).value);
    assert.ok(port>0);
    await page.goto('http://127.0.0.1:'+port+'/');
    const routes=[];
    for (const route of ['wt','ws','fallback']) {
      const context={matchId,release,role:0,ticket:'fixture',wsUrl:'ws://127.0.0.1:'+port+'/socket'};
      if (route!=='ws') Object.assign(context,{wtPin,wtUrl:'https://127.0.0.1:'+port+'/wt/lab'});
      if (route==='fallback') context.wtPin=Buffer.alloc(32).toString('base64');
      const result=await page.evaluate(async context=>{
        const {connectMatch}=await import('/match-v1.js');
        return new Promise((resolve,reject)=>{
          const timer=setTimeout(()=>{client.dispose();reject(Error('Transport deadline'));},8000);
          const client=connectMatch({context,encoding:'protobuf',
            onState(view) {
              if (view.value!==11 || !client.sendInput({x:17})) reject(Error('Invalid baseline'));
            },
            onFinished(result){clearTimeout(timer);client.dispose();resolve(result.score);}
          });
        });
      },context);
      assert.equal(result,17);
      assert.equal((await lines.next()).value,'completed '+(route==='wt'?'wt':'ws'));
      routes.push(route);
    }
    return {protocol:1,encoding:'protobuf',routes};
  } finally {
    if (child?.exitCode===null && child.signalCode===null) {
      const exit=once(child,'exit');
      child.kill();
      await exit;
    }
    rmSync(dir,{force:true,recursive:true});
  }
}
