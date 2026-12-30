'use strict';
const api = chrome.declarativeNetRequest;
const ask = chrome.runtime.getURL("ask.html");
const waiting = new Map();
const temporary = new Map();
const loading = new Set();
const retryDelays = [2000, 4000, 8000, 16000, 30000];
let pipe, state = {active:false, sites:[], dual_exit:false, primary_label:"", secondary_label:""}, queue = Promise.resolve(), next = 10000;
let wasConnected = false, retryAttempt = 0, retryTimer = null, retryGen = 0;
const hostPattern = h => "^https?://"+h.replaceAll(".","\\.")+"(:[0-9]+)?/";
const base = {resourceTypes:["main_frame"], requestMethods:["get"]};

// One document request per tab. No webRequest, browsing history, or page content access.
function rules(snapshot){
  if(!snapshot.active) return [];
  const answer = [
    {id:1,priority:1,action:{type:"redirect",redirect:{regexSubstitution:ask+"#\\0"}},
      condition:{...base,regexFilter:"^https?://([a-z0-9-]+\\.)+[a-z][a-z0-9-]*(:[0-9]+)?/.*",excludedRequestDomains:["localhost","local","lan","home.arpa"]}}
  ];
  let id=10;
  for(const item of snapshot.sites || []){
    answer.push({id:id++,priority:3,action:{type:"allow"},condition:{...base,
       ...(item.sub?{requestDomains:[item.host]}:{regexFilter:hostPattern(item.host)})}});
  }
  return answer;
}
function run(work){
  const promise=queue.then(work,work);
  queue=promise.catch(()=>{});
  return promise;
}
async function set(snapshot){
  // A host from a previous install cannot distinguish concurrent browsers.
  const compatible=snapshot.version===2;
  const ready=compatible && snapshot.active===true;
  const dual=ready && snapshot.dual_exit===true;
  const updated={
    active:ready,
    sites:ready?snapshot.sites:[],
    dual_exit:dual,
    primary_label:dual && typeof snapshot.primary_label==="string" ? snapshot.primary_label.slice(0,24) : "",
    secondary_label:dual && typeof snapshot.secondary_label==="string" ? snapshot.secondary_label.slice(0,24) : ""
  };
  const live=await api.getSessionRules();
  const keep=ready&&state.active?new Set(temporary.values()):new Set();
  await api.updateSessionRules({removeRuleIds:live.filter(r=>!keep.has(r.id)).map(r=>r.id),addRules:rules(updated)});
  if(!ready){
    temporary.clear();loading.clear();
    for(const w of waiting.values())w.finish({allow:false,reason:"offline"});
    waiting.clear();
  }
  state=updated;
  const linked=pipe&&compatible;
  await chrome.action.setBadgeText({text:ready?"问":(linked?"":"离线")});
  await chrome.action.setBadgeBackgroundColor({color:ready?"#11695d":"#526777"});
  await chrome.action.setTitle({title:ready?"行舟 Connect · 新网站先询问":(linked?"行舟 Connect · 已连接，当前浏览器不询问":"先打开新版行舟 Connect，再点击重连")});
}
async function release(tabId,host){
  const old=temporary.get(tabId);
  const id=++next;
  await api.updateSessionRules({removeRuleIds:old?[old]:[],addRules:[{
    id,priority:5,action:{type:"allow"},condition:{...base,tabIds:[tabId],regexFilter:hostPattern(host)}
  }]});
  loading.delete(tabId);
  temporary.set(tabId,id);
  setTimeout(()=>run(()=>clearTab(tabId,id)),30000);
}
async function clearTab(tabId,id=temporary.get(tabId)){
  if(id && temporary.get(tabId)===id){
    temporary.delete(tabId);loading.delete(tabId);
    await api.updateSessionRules({removeRuleIds:[id]});
  }
}
function offline(){
  for(const payload of waiting.values()) payload.finish({allow:false,reason:"offline"});
  waiting.clear();
  return run(()=>set({active:false,sites:[]}));
}
function cancelRetry(){
  if(retryTimer!==null){
    if(typeof clearTimeout==="function")clearTimeout(retryTimer);
    retryTimer=null;
  }
  retryGen++;
}
function stopReconnect(){
  wasConnected=false;
  retryAttempt=0;
  cancelRetry();
}
function isUnregisteredError(msg){
  return typeof msg==="string" && /not found|forbidden|not registered/i.test(msg);
}
function scheduleReconnect(){
  if(!wasConnected || pipe || retryTimer!==null)return;
  if(retryAttempt>=retryDelays.length){
    wasConnected=false;
    return;
  }
  const delay=retryDelays[retryAttempt++];
  const gen=++retryGen;
  retryTimer=setTimeout(()=>{
    if(gen!==retryGen)return;
    retryTimer=null;
    connect();
  },delay);
}
function connect(manual=false){
  if(manual){
    cancelRetry();
    retryAttempt=0;
  }
  if(pipe)return;
  let port;
  try{port=chrome.runtime.connectNative("io.xingzhou.connect");}
  catch{void offline();scheduleReconnect();return;}
  pipe=port;
  port.onDisconnect.addListener(()=>{
    const err=chrome.runtime.lastError?.message;
    if(port!==pipe)return;
    pipe=null;
    void offline();
    if(isUnregisteredError(err)){stopReconnect();return;}
    scheduleReconnect();
  });
  port.onMessage.addListener(m=>{
    if(port!==pipe)return;
    if(m.op==="disconnect"){
      stopReconnect();
      pipe=null;
      try{port.disconnect();}catch{}
      void offline();
      return;
    }
    if(m.op==="state") {
      if(m.version===2){
        wasConnected=true;
        retryAttempt=0;
        cancelRetry();
      }
      void run(()=>port===pipe?set(m):undefined).catch(()=>{
        if(port===pipe){stopReconnect();pipe=null;port.disconnect();void offline();}
      });
    }
    if(m.op==="decision"){
      wasConnected=true;
      retryAttempt=0;
      cancelRetry();
      const w=waiting.get(m.qid);
      if(!w || w.host!==m.host)return;
      waiting.delete(m.qid);
      void run(async()=>{
        if(port!==pipe || !m.allow || !state.active){w.finish({allow:false,reason:"cancel"});return;}
        await release(w.tabId,m.host);
        w.finish({allow:true});
      }).catch(()=>w.finish({allow:false,reason:"offline"}));
    }
  });
}
chrome.runtime.onMessage.addListener((m,sender,finish)=>{
  const tabId=sender.tab?.id;
  if(sender.id!==chrome.runtime.id || sender.frameId!==0 || tabId===undefined ||
     !sender.url?.startsWith(ask+"#"))return false;
  if(m?.op==="info"){
    finish({
      active:!!(pipe && state.active),
      dual_exit:!!(pipe && state.active && state.dual_exit),
      primary_label:state.primary_label,
      secondary_label:state.secondary_label
    });
    return false;
  }
  if(m?.op!=="ask")return false;
  let host;
  try{
    const target=new URL(sender.url.substring(ask.length+1));
    if(!["https:","http:"].includes(target.protocol) || target.username || target.password)throw Error();
    host=target.hostname.toLowerCase();
    if(host!==m.host || host.length>253 || !/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}$/.test(host) ||
       /(?:^|\.)(?:localhost|local|lan|home\.arpa)$/.test(host) || host.endsWith("-"))throw Error();
  }catch{finish({allow:false,reason:"invalid"});return false;}
  const via=m.via;
  if(via!==undefined && via!==null){
    const allowedVia=via==="proxy" || via==="direct" || via==="once" || (via==="secondary" && state.dual_exit===true);
    if(!allowedVia){finish({allow:false,reason:"invalid"});return false;}
  }
  if(!pipe || !state.active){finish({allow:false,reason:"offline"});return false;}
  if(waiting.size>=8){finish({allow:false,reason:"busy"});return false;}
  const qid=Array.from(crypto.getRandomValues(new Uint8Array(12)),b=>b.toString(16).padStart(2,"0")).join("");
  waiting.set(qid,{host,tabId,finish});
  const payload=via?{op:"ask",host,qid,via}:{op:"ask",host,qid};
  try{pipe.postMessage(payload);}
  catch{waiting.delete(qid);finish({allow:false,reason:"offline"});return false;}
  return true;
});
chrome.tabs.onUpdated.addListener((id,info)=>{
  const rule=temporary.get(id);
  if(!rule)return;
  // The interstitial itself may finish after an extremely fast response.
  // Expire the exception only after the *next* navigation completes.
  if(info.status==="loading")loading.add(id);
  if(info.status==="complete" && loading.has(id))void run(()=>clearTab(id,rule));
});
chrome.tabs.onRemoved.addListener(id=>{
  void run(()=>clearTab(id));
  for(const [key,w] of waiting)if(w.tabId===id)waiting.delete(key);
});
chrome.action.onClicked.addListener(()=>connect(true));
chrome.runtime.onInstalled.addListener(()=>connect(true));
chrome.runtime.onStartup.addListener(()=>connect(true));
void offline();
connect();
