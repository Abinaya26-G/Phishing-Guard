// Capture normal link clicks and ask the local API before navigation.
// API failure is fail-open so a service outage does not strand the user.
document.addEventListener("click", async (event)=>{
  const anchor = event.target?.closest?.("a[href]");
  if(!anchor || event.defaultPrevented || event.button!==0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
  let target;
  try{target=new URL(anchor.href,location.href);}catch{return;}
  if(!["http:","https:"].includes(target.protocol) || target.origin===location.origin) return;
  event.preventDefault();
  const destination=target.href;
  chrome.runtime.sendMessage({type:"CHECK_URL",url:destination},(result)=>{
    // A phishing result navigates this tab to warning.html in background.js.
    // Legitimate result or API error: continue to the original destination.
    if(chrome.runtime.lastError || !result?.ok || result.verdict?.verdict!=="phishing"){
      location.href=destination;
    }
  });
},true);
