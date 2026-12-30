'use strict';
const $=id=>document.getElementById(id);
const raw=location.hash.slice(1);
$("cancel").onclick=()=>history.length>1?history.back():window.close();
$("again").onclick=()=>location.reload();
async function sendAsk(target,via){
  const req=via?{op:"ask",host:target.hostname,via}:{op:"ask",host:target.hostname};
  try{
    const answer=await chrome.runtime.sendMessage(req);
    if(answer?.allow){location.replace(target.href);return;}
    if(answer?.reason==="cancel"){$("message").textContent="已取消访问。";$("again").hidden=false;return;}
    if(answer?.reason==="busy"){$("message").textContent="等待确认的页面较多，请先处理其他提示。";$("again").hidden=false;return;}
  }catch{}
  $("message").textContent="请打开行舟 Connect，确认该浏览器已连接并选择「按网站」，再点扩展图标重连。";
  $("again").hidden=false;
}
async function ask(){
  let target;
  try{
    target=new URL(raw);
    if(!["http:","https:"].includes(target.protocol)||target.username||target.password)throw Error();
  }catch{
    $("host").textContent="无法识别目标";
    $("message").textContent="只支持普通 HTTP 或 HTTPS 网页。";
    return;
  }
  $("host").textContent=target.hostname;
  let info=null;
  try{info=await chrome.runtime.sendMessage({op:"info"});}catch{}
  if(info?.active && info?.dual_exit===true){
    const priLabel=info.primary_label||"主出口";
    const secLabel=info.secondary_label||"副出口";
    $("primary").textContent=priLabel==="主出口"?"走主出口":`走主出口（${priLabel}）`;
    $("secondary").textContent=`走副出口（${secLabel}）`;
    $("direct").textContent="直连";
    $("message").textContent="双出口协同分流已启用，请为此网站选择出口：";
    $("choices").hidden=false;
    const choose=via=>{
      $("primary").disabled=$("secondary").disabled=$("direct").disabled=true;
      $("message").textContent="正在应用所选出口…";
      void sendAsk(target,via);
    };
    $("primary").onclick=()=>choose("proxy");
    $("secondary").onclick=()=>choose("secondary");
    $("direct").onclick=()=>choose("direct");
    return;
  }
  await sendAsk(target,null);
}
void ask();
