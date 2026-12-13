import {checkXon,getPublicCatalogue,checkPassword} from './breach-client.js';
const $=id=>document.getElementById(id);
const demo=[{title:'Example Shop (fictional)',domain:'example.invalid',date:'2024-01-01',count:12000,classes:['Email addresses','Passwords'],verified:false},{title:'Example Forum (fictional)',domain:'example.invalid',date:'2025-02-01',count:5000,classes:['Email addresses','Usernames'],verified:false}];
function node(tag,text){const n=document.createElement(tag);n.textContent=text;return n;}
function render(container,records){container.replaceChildren();for(const b of records){const card=node('article','');card.append(node('h3',b.title||b.name),node('p',[b.domain,b.date||'Date not supplied'].filter(Boolean).join(' · ')));const tags=node('div','');tags.className='tags';for(const item of b.classes||[])tags.append(node('span',item));if(!b.classes?.length)tags.append(node('span','Data categories not supplied'));card.append(tags,node('p','Affected records in incident: '+(b.count==null?'Not supplied':Number(b.count).toLocaleString())),node('p',b.verified?'Provider marks breach verified':'Not marked verified'));if(b.description){const details=node('details','');details.append(node('summary','About this incident'),node('p',b.description));card.append(details);}container.append(card);}}
let resultRecords=[],resultShown=12;
function showResults(){render($('records'),resultRecords.slice(0,resultShown));$('results-more').hidden=resultRecords.length<=resultShown;}
function result(title,message,records=[]){$('result').hidden=false;$('result-title').textContent=title;$('result-message').textContent=message;resultRecords=records;resultShown=12;showResults();$('result').scrollIntoView({behavior:matchMedia('(prefers-reduced-motion: reduce)').matches?'instant':'smooth',block:'start'});}
$('results-more').addEventListener('click',()=>{resultShown+=12;showResults();});
$('demo').addEventListener('click',()=>result('Sample report — fictional data','These invented examples are not linked to any searched email.',demo));
let hibpReady=false,proxyReady=false,lastCheck=0;
const statusReady=fetch('/api/status',{cache:'no-store',signal:AbortSignal.timeout(5000)}).then(async r=>{if(!r.ok||!r.headers.get('content-type')?.includes('application/json'))return;const data=await r.json();proxyReady=data.proxyAvailable===true;$('transport').textContent=proxyReady?'Serverless proxy connected. Optional fallback and one-hour memory caching are available.':'Direct free checks available.';$('fallback').disabled=!proxyReady;$('cache').disabled=!proxyReady;hibpReady=data.hibpAvailable===true;$('hibp-option').disabled=!hibpReady;$('hibp-option').textContent=hibpReady?'Have I Been Pwned — configured subscription':'Have I Been Pwned — requires server API key';}).catch(()=>{}).finally(()=>{if(!proxyReady)$('transport').textContent='Static hosting mode: free email and password checks work directly. Fallback and caching require the serverless API.';});
$('provider').addEventListener('change',()=>{$('consent').checked=false;$('provider-name').textContent=$('provider').value==='hibp'?'Have I Been Pwned':'XposedOrNot';});
$('check').addEventListener('submit',async e=>{
 e.preventDefault();if(!$('consent').checked)return;
 if(Date.now()-lastCheck<1500){result('Please wait a moment','Allow a little time between checks.');return;}lastCheck=Date.now();
 const button=e.currentTarget.querySelector('button'),provider=$('provider').value;button.disabled=true;$('demo').disabled=true;$('provider').disabled=true;
 result('Checking exposure…','Querying '+(provider==='hibp'?'Have I Been Pwned':'XposedOrNot')+'. Your email is not saved by this app.');
 try{
  let data;
  if(provider==='xon'){
   await statusReady;
   if(proxyReady){
    const r=await fetch('/api/check',{method:'POST',headers:{'Content-Type':'application/json'},cache:'no-store',signal:AbortSignal.timeout(40000),body:JSON.stringify({email:$('email').value,consent:true,provider:'xon',allowFallback:$('fallback').checked,allowCache:$('cache').checked})});
    if(!r.headers.get('content-type')?.includes('application/json'))throw Error('The proxy is unavailable. Please reload and try again.');
    data=await r.json();if(!r.ok)throw Error(data.message||'Search unavailable.');
   }else{data=await checkXon($('email').value);}
  }
  else{
   if(!hibpReady)throw Error('HIBP is not configured. Choose the free XposedOrNot option.');
   const response=await fetch('/api/check',{method:'POST',headers:{'Content-Type':'application/json'},cache:'no-store',signal:AbortSignal.timeout(20000),body:JSON.stringify({email:$('email').value,consent:true,provider:'hibp'})});
   if(!response.headers.get('content-type')?.includes('application/json'))throw Error('The HIBP server route is unavailable. Choose XposedOrNot for a free check.');
   data=await response.json();if(!response.ok)throw Error(data.message||'Search unavailable');
  }
  if(data.status==='no_matches')result('No publicly disclosable matches',(data.notice?data.notice+' ':'')+data.provider+' returned no public matches. Hidden/private records and unknown breaches may exist. This is not proof that your account is safe.');
  else if(data.status==='matches')result('Known exposure found',(data.notice?data.notice+' ':'')+data.records.length+' breach source(s) returned by '+data.provider+'. '+(data.aggregateClasses?.length?'Exposed categories across ALL matching sources: '+data.aggregateClasses.join(', ')+'. These categories are not mapped to individual sources. ':'Categories describe incidents, not every field exposed for your account. ')+(data.cached?'Cached result from '+new Date(data.checkedAt).toLocaleString()+'.':''),data.records);
  else throw Error('Unexpected provider result. No conclusion can be drawn.');
 }catch(err){result('Search unavailable',err.name==='TimeoutError'?'The provider timed out. No conclusion can be drawn.':err.message||'Try again later. No conclusion can be drawn.');}
 finally{button.disabled=false;$('demo').disabled=false;$('provider').disabled=false;}
});
let catalogue=[],shown=24;
function filter(){const q=$('filter').value.toLowerCase();const matching=catalogue.filter(b=>[b.title,b.domain,...b.classes].join(' ').toLowerCase().includes(q));render($('catalogue'),matching.slice(0,shown));$('more').hidden=matching.length<=shown;$('catalogue-count').textContent=matching.length+' matching records';}
$('load').addEventListener('click',async()=>{const button=$('load');button.disabled=true;$('catalogue-status').textContent='Loading public catalogue…';try{const d=await getPublicCatalogue();catalogue=d.records;$('filter').disabled=false;$('catalogue-status').textContent=catalogue.length+' public HIBP records · Retrieved '+new Date(d.asOf).toLocaleString();shown=24;filter();}catch(e){$('catalogue-status').textContent=e.message||'Catalogue unavailable';}finally{button.disabled=false;}});
$('filter').addEventListener('input',()=>{shown=24;filter();});$('more').addEventListener('click',()=>{shown+=24;filter();});

$('password-check').addEventListener('submit',async e=>{
 e.preventDefault();const button=e.currentTarget.querySelector('button');button.disabled=true;
 let password=$('password').value;$('password').value='';$('password-result').textContent='Hashing locally and checking a five-character prefix…';
 try{const check=checkPassword(password);password='';const data=await check;$('password-result').textContent=data.found?'This password appears '+data.occurrences.toLocaleString()+' times in Pwned Passwords. Change it wherever you use it.':'No match in Pwned Passwords. This does not prove the password is strong or safe.';}
 catch(error){$('password-result').textContent=error.message||'Password check unavailable.';}finally{password='';button.disabled=false;}
});
