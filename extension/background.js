const DEFAULTS = {apiBase:"http://127.0.0.1:8000", apiKey:"dev-change-me"};
chrome.runtime.onInstalled.addListener(async()=>{
  const current = await chrome.storage.sync.get(Object.keys(DEFAULTS));
  await chrome.storage.sync.set({...DEFAULTS,...current});
});
chrome.runtime.onMessage.addListener((message,sender,sendResponse)=>{
  if(message?.type!=="CHECK_URL") return;
  (async()=>{
    try{
      const cfg = {...DEFAULTS,...await chrome.storage.sync.get(Object.keys(DEFAULTS))};
      const response = await fetch(cfg.apiBase.replace(/\/$/,"")+"/api/check",{
        method:"POST",headers:{"Content-Type":"application/json","X-API-Key":cfg.apiKey},
        body:JSON.stringify({url:message.url,source:"chrome-extension"})
      });
      if(!response.ok) throw new Error("API returned "+response.status);
      const verdict = await response.json();
      if(verdict.verdict==="phishing" && sender.tab?.id!==undefined){
        const warning = chrome.runtime.getURL("warning.html")+"?url="+encodeURIComponent(message.url)+"&reasons="+encodeURIComponent(JSON.stringify(verdict.reasons||[]));
        await chrome.tabs.update(sender.tab.id,{url:warning});
      }
      sendResponse({ok:true,verdict});
    }catch(error){sendResponse({ok:false,error:error.message});}
  })();
  return true;
});
