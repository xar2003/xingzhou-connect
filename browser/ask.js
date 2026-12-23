'use strict';
const $=id=>document.getElementById(id);
const raw=location.hash.slice(1);
$("cancel").onclick=()=>history.length>1?history.back():window.close();
$("again").onclick=()=>location.reload();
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
  try{
    const answer=await chrome.runtime.sendMessage({op:"ask",host:target.hostname});
    if(answer?.allow){location.replace(target.href);return;}
    if(answer?.reason==="cancel"){$("message").textContent="已取消访问。";$("again").hidden=false;return;}
    if(answer?.reason==="busy"){$("message").textContent="等待确认的页面较多，请先处理其他提示。";$("again").hidden=false;return;}
  }catch{}
  $("message").textContent="请打开行舟 Connect，确认该浏览器已连接并选择「按网站」，再点扩展图标重连。";
  $("again").hidden=false;
}
void ask();
