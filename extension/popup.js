const AR={Dangerous:['خطير','#e5484d'],Suspicious:['مشبوه','#f2a20c'],Safe:['آمن','#12b76a'],Unknown:['غير محسوم','#8a9bb8']};
const out=document.getElementById('out');
function esc(s){const d=document.createElement('div');d.textContent=s??'';return d.innerHTML}
chrome.storage.local.get(['server','key'],async cfg=>{
  const server=(cfg.server||'http://127.0.0.1:5000').replace(/\/$/,'');
  if(!cfg.key){out.innerHTML='أضف مفتاح الـ API من صفحة الإعدادات في المنصة.<button id="o">الإعدادات</button>';
    document.getElementById('o').onclick=()=>chrome.runtime.openOptionsPage();return}
  const [tab]=await chrome.tabs.query({active:true,currentWindow:true});
  if(!tab||!/^https?:/.test(tab.url)){out.textContent='هذه الصفحة لا يمكن فحصها.';return}
  try{
    const r=await fetch(server+'/api/v1/scan',{method:'POST',headers:{'X-API-Key':cfg.key,'Content-Type':'application/json'},
      body:JSON.stringify({url:tab.url,virustotal:false})});
    const d=await r.json();if(!r.ok){out.textContent=d.error||('خطأ '+r.status);return}
    const [t,c]=AR[d.verdict]||[d.verdict,'#8a9bb8'];
    out.innerHTML=`<div class="v" style="color:${c}">${t} · ${d.score}/100</div><div class="u">${esc(tab.url)}</div>`+
      (d.evidence||[]).slice(0,4).map(e=>`<div class="ev">${esc(e.description)}</div>`).join('')+
      `<a class="btn" target="_blank" href="${server}/scan/${d.id}">التفاصيل الكاملة</a>`;
    chrome.action.setBadgeText({text:t.slice(0,3),tabId:tab.id});chrome.action.setBadgeBackgroundColor({color:c,tabId:tab.id});
  }catch(e){out.textContent='المنصة غير متاحة على '+server+' — شغّل app.py.'}
});
