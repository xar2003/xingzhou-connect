import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, webcrypto } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { runInNewContext } from 'node:vm';

const read = path => readFileSync(new URL('../' + path, import.meta.url), 'utf8');
const manifest = JSON.parse(read('browser/manifest.json'));
const code = read('browser/worker.js');
const id = createHash('sha256').update(Buffer.from(manifest.key,'base64')).digest('hex')
  .slice(0,32).replace(/./g, c => String.fromCharCode(97 + parseInt(c,16)));
const event = () => {
  let listener;
  return {addListener(fn) {listener=fn;}, fire(...args){return listener(...args);}};
};
const tick = () => new Promise(resolve => setImmediate(resolve));
async function harness() {
  const messages=[], rules=new Map(), timeouts=[];
  const channel={onMessage:event(),onDisconnect:event(),postMessage(m){messages.push(m);},disconnect(){}};
  const tabs={onRemoved:event(),onUpdated:event()};
  const chrome={
    runtime:{
      id,onInstalled:event(),onStartup:event(),onMessage:event(),
      getURL:path=>'chrome-extension://'+id+'/'+path,
      connectNative(name){assert.equal(name,'io.xingzhou.connect');return channel;}
    }, tabs,
    action:{onClicked:event(),async setBadgeText(){},async setBadgeBackgroundColor(){},async setTitle(){}},
    declarativeNetRequest:{
      async getSessionRules(){return [...rules.values()];},
      async updateSessionRules({removeRuleIds=[],addRules=[]}){
        removeRuleIds.forEach(n=>rules.delete(n));
        addRules.forEach(r=>{assert(!rules.has(r.id));rules.set(r.id,r);});
      }
    }
  };
  runInNewContext(code,{chrome,crypto:webcrypto,URL,setTimeout(fn,ms){timeouts.push({fn,ms});}});
  await tick();
  const state=async (override={})=>{
    channel.onMessage.fire({op:'state',version:2,active:true,sites:[],...override});
    await tick();
  };
  const request=(host='mail.example.org',url='https://mail.example.org/a?q=private#piece',tabId=17,changes={})=>{
    const replies=[];
    const open=chrome.runtime.onMessage.fire({op:'ask',host},{
      id,frameId:0,tab:{id:tabId},url:chrome.runtime.getURL('ask.html')+'#'+url,...changes
    },m=>replies.push(m));
    return {open,replies};
  };
  return {state,channel,messages,rules,tabs,request,timeouts};
}
test('extension identity, icon files and minimal permissions match desktop',()=>{
  assert(read('src/Xingzhou.Desktop/BrowserBridge.cs').includes('"'+id+'"'));
  assert.deepEqual(manifest.permissions,['nativeMessaging','declarativeNetRequestWithHostAccess']);
  for (const [size,file] of Object.entries(manifest.icons)){
    const png=readFileSync(new URL('../browser/'+file,import.meta.url));
    assert.equal(png.readUInt32BE(16),Number(size));
    assert.equal(png.readUInt32BE(20),Number(size));
  }
});
test('offline and incompatible hosts install no redirect rules',async()=>{
  const h=await harness();
  assert.equal(h.rules.size,0);
  await h.state({version:1});
  assert.equal(h.rules.size,0);
  assert.equal(h.request().replies[0].reason,'offline');
  await h.state({sites:[{host:'mail.example.org',sub:false},{host:'other.example.org',sub:true}]});
  assert.equal(h.rules.size,3);
  assert.equal(h.rules.get(1).condition.resourceTypes.join(','),'main_frame');
  assert.equal(h.rules.get(1).condition.requestMethods.join(','),'get');
  const exact=new RegExp(h.rules.get(10).condition.regexFilter);
  assert(exact.test('https://mail.example.org:443/inbox'));
  assert(!exact.test('https://mail.example.org.invalid/'));
  assert.equal(h.rules.get(11).condition.requestDomains.join(','),'other.example.org');
  await h.state({active:false});
  assert.equal(h.rules.size,0);
});
test('only a domain and correlation id go to native host, temporary permits are tab-bound',async()=>{
  const h=await harness();await h.state();
  const a=h.request();assert(a.open);
  const m=h.messages.at(-1);
  assert.deepEqual(Object.keys(m).sort(),['host','op','qid']);
  assert.equal(m.host,'mail.example.org');assert.match(m.qid,/^[0-9a-f]{24}$/);
  h.channel.onMessage.fire({...m,op:'decision',host:'other.example.org',allow:true});
  await tick();assert.equal(a.replies.length,0);
  h.channel.onMessage.fire({...m,op:'decision',allow:true});await tick();
  assert.equal(a.replies[0].allow,true);
  const entry=[...h.rules.values()].find(r=>r.priority===5);
  assert.equal(entry.condition.tabIds.join(','),'17');
  assert.equal(h.timeouts[0].ms,30000);
  h.tabs.onUpdated.fire(17,{status:'complete'});await tick();
  assert(h.rules.has(entry.id));
  h.tabs.onUpdated.fire(17,{status:'loading'});h.tabs.onUpdated.fire(17,{status:'complete'});await tick();
  assert(!h.rules.has(entry.id));
});
test('invalid input is local, canceled or closed tabs never get an exception',async()=>{
  const h=await harness();await h.state();
  for (const url of ['file:///private','https://u:p@mail.example.org/','https://other.example.org/'])
    assert.equal(h.request('mail.example.org',url).replies[0].reason,'invalid');
  for (const host of ['localhost','test.lan','127.0.0.1','office.home.arpa'])
    assert.equal(h.request(host,'http://'+host+'/').replies[0].reason,'invalid');
  assert(!h.request(undefined,undefined,17,{frameId:1}).open);
  assert(!h.request(undefined,undefined,17,{id:'other'}).open);
  assert.equal(h.messages.length,0);
  const a=h.request();
  h.channel.onMessage.fire({...h.messages.at(-1),op:'decision',allow:false});await tick();
  assert.equal(a.replies[0].reason,'cancel');
  h.request();h.tabs.onRemoved.fire(17);
  h.channel.onMessage.fire({...h.messages.at(-1),op:'decision',allow:true});await tick();
  assert.equal(h.rules.size,1);
});
test('disconnect drops all pending and temporary state',async()=>{
  const h=await harness();await h.state();
  const pending=Array.from({length:8},(_,i)=>h.request(undefined,undefined,i));
  assert.equal(h.request().replies[0].reason,'busy');
  h.channel.onDisconnect.fire();await tick();
  assert(pending.every(p=>p.replies[0].reason==='offline'));
  assert.equal(h.rules.size,0);
});
async function reconnectHarness(){
  const ports=[], rules=new Map(), timers=new Map();
  let timerId=0, cleared=0, lastError=undefined, connectThrows=false;
  const makePort=()=>{
    let disconnected=false;
    const p={
      onMessage:event(), onDisconnect:event(), messages:[],
      postMessage(m){p.messages.push(m);},
      disconnect(){disconnected=true;},
      get disconnected(){return disconnected;}
    };
    ports.push(p);
    return p;
  };
  const tabs={onRemoved:event(),onUpdated:event()};
  const runtime={
    id, onInstalled:event(), onStartup:event(), onMessage:event(),
    get lastError(){return lastError;},
    getURL:path=>'chrome-extension://'+id+'/'+path,
    connectNative(name){
      assert.equal(name,'io.xingzhou.connect');
      if(connectThrows) throw new Error('connect failed');
      return makePort();
    }
  };
  const chrome={
    runtime, tabs,
    action:{onClicked:event(),async setBadgeText(){},async setBadgeBackgroundColor(){},async setTitle(){}},
    declarativeNetRequest:{
      async getSessionRules(){return [...rules.values()];},
      async updateSessionRules({removeRuleIds=[],addRules=[]}){
        removeRuleIds.forEach(n=>rules.delete(n));
        addRules.forEach(r=>{assert(!rules.has(r.id));rules.set(r.id,r);});
      }
    }
  };
  const scheduled=[];
  const setTimeout=(fn,ms)=>{
    const key=++timerId;
    const entry={id:key,fn,ms,cleared:false};
    timers.set(key,entry);
    scheduled.push(entry);
    return key;
  };
  const clearTimeout=key=>{
    const entry=timers.get(key);
    if(entry){entry.cleared=true;timers.delete(key);cleared++;}
  };
  runInNewContext(code,{chrome,crypto:webcrypto,URL,setTimeout,clearTimeout});
  await tick();
  const fireNext=async()=>{
    const entry=[...timers.values()][0];
    assert(entry,'expected pending timer');
    timers.delete(entry.id);
    entry.fn();
    await tick();
    return entry.ms;
  };
  return {
    ports,rules,timers,scheduled,chrome,
    get cleared(){return cleared;},
    setLastError(err){lastError=err;},
    setConnectThrows(flag){connectThrows=flag;},
    fireNext
  };
}
test('bounded exponential backoff auto-reconnect, reset and cleanup on disconnect',async()=>{
  // 1. Never connected before -> no auto-reconnect loop on startup failure.
  const fresh=await reconnectHarness();
  assert.equal(fresh.ports.length,1);
  fresh.ports[0].onDisconnect.fire();await tick();
  assert.equal(fresh.timers.size,0);

  // 2. Previously connected -> bounded backoff [2s,4s,8s,16s,30s], stops after 5 retries.
  const h=await reconnectHarness();
  h.ports[0].onMessage.fire({op:'state',version:2,active:true,sites:[]});await tick();
  assert.equal(h.rules.size,1);
  h.ports[0].onDisconnect.fire();await tick();
  assert.equal(h.rules.size,0);
  const delays=[];
  for(let i=0;i<5;i++){
    delays.push(await h.fireNext());
    h.ports.at(-1).onDisconnect.fire();await tick();
  }
  assert.deepEqual(delays,[2000,4000,8000,16000,30000]);
  assert.equal(h.ports.length,6);
  assert.equal(h.timers.size,0);

  // 3. Successful message resets backoff; manual click cancels pending timer.
  const r=await reconnectHarness();
  r.ports[0].onMessage.fire({op:'state',version:2,active:true,sites:[]});await tick();
  r.ports[0].onDisconnect.fire();await tick();
  assert.equal(await r.fireNext(),2000);
  r.ports[1].onDisconnect.fire();await tick();
  assert.equal(await r.fireNext(),4000);
  r.ports[2].onMessage.fire({op:'state',version:2,active:true,sites:[]});await tick();
  r.ports[2].onDisconnect.fire();await tick();
  assert.equal([...r.timers.values()][0].ms,2000);
  r.chrome.action.onClicked.fire({});await tick();
  assert.equal(r.cleared,1);
  assert.equal(r.timers.size,0);
  assert.equal(r.ports.length,4);

  // 4. Explicit unregister (host not found) cancels further retries immediately.
  const u=await reconnectHarness();
  u.ports[0].onMessage.fire({op:'state',version:2,active:true,sites:[]});await tick();
  u.setLastError({message:'Specified native messaging host not found.'});
  u.ports[0].onDisconnect.fire();await tick();
  assert.equal(u.timers.size,0);

  // 5. Explicit clean stop message drops rules and never schedules reconnect.
  const c=await reconnectHarness();
  c.ports[0].onMessage.fire({op:'state',version:2,active:true,sites:[]});await tick();
  assert.equal(c.rules.size,1);
  c.ports[0].onMessage.fire({op:'disconnect'});await tick();
  assert.equal(c.rules.size,0);
  assert.equal(c.ports[0].disconnected,true);
  assert.equal(c.timers.size,0);
});
test('dual-exit 3-way choice supports secondary when dual_exit is active and stays backward-compatible when off',async()=>{
  const h2=await reconnectHarness();
  const url='https://video.example.org/watch';
  const askUrl='chrome-extension://'+id+'/ask.html#'+url;
  const send=(msg,tabId=23)=>{
    const replies=[];
    const open=h2.chrome.runtime.onMessage.fire(msg,{id,frameId:0,tab:{id:tabId},url:askUrl},m=>replies.push(m));
    return {open,replies};
  };
  // Single-exit mode: dual_exit absent -> info reports false and secondary via is rejected locally.
  h2.ports[0].onMessage.fire({op:'state',version:2,active:true,sites:[]});await tick();
  const singleInfo=send({op:'info'});
  assert.equal(singleInfo.replies[0].active,true);
  assert.equal(singleInfo.replies[0].dual_exit,false);
  const blockedSec=send({op:'ask',host:'video.example.org',via:'secondary'});
  assert.equal(blockedSec.open,false);
  assert.equal(blockedSec.replies[0].reason,'invalid');
  assert.equal(h2.ports[0].messages.length,0);

  // Dual-exit mode: info exposes labels, secondary/proxy/direct choices forward cleanly, invalid via rejected.
  h2.ports[0].onMessage.fire({
    op:'state',version:2,active:true,dual_exit:true,
    primary_label:'住宅纯净',secondary_label:'高速常规',sites:[]
  });await tick();
  const dualInfo=send({op:'info'});
  assert.deepEqual({...dualInfo.replies[0]},{
    active:true,dual_exit:true,primary_label:'住宅纯净',secondary_label:'高速常规'
  });
  const badVia=send({op:'ask',host:'video.example.org',via:'evil'});
  assert.equal(badVia.open,false);
  assert.equal(badVia.replies[0].reason,'invalid');

  const secReq=send({op:'ask',host:'video.example.org',via:'secondary'},29);
  assert.equal(secReq.open,true);
  const sent=h2.ports[0].messages.at(-1);
  assert.deepEqual(Object.keys(sent).sort(),['host','op','qid','via']);
  assert.equal(sent.host,'video.example.org');
  assert.equal(sent.via,'secondary');
  assert.match(sent.qid,/^[0-9a-f]{24}$/);
  h2.ports[0].onMessage.fire({op:'decision',host:sent.host,qid:sent.qid,allow:true});await tick();
  assert.equal(secReq.replies[0].allow,true);
  assert([...h2.rules.values()].some(r=>r.priority===5 && r.condition.tabIds?.includes(29)));

  // Verify ask.html & ask.js wire the 3rd secondary button cleanly without adding manifest permissions.
  const askHtml=read('browser/ask.html');
  const askJs=read('browser/ask.js');
  assert(askHtml.includes('id="secondary"'));
  assert(askJs.includes('走副出口（${secLabel}）'));
  assert(askJs.includes('choose("secondary")'));
  assert.deepEqual(manifest.permissions,['nativeMessaging','declarativeNetRequestWithHostAccess']);
});
