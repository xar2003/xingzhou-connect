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
