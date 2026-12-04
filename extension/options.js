const s=document.getElementById('server'),k=document.getElementById('key');
chrome.storage.local.get(['server','key'],c=>{s.value=c.server||'http://127.0.0.1:5000';k.value=c.key||''});
document.getElementById('save').onclick=()=>chrome.storage.local.set({server:s.value.trim(),key:k.value.trim()},()=>{document.getElementById('ok').textContent='تم الحفظ ✔'});
