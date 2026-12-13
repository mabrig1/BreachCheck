import {checkFreeEmail, getPublicCatalogue, validEmail, project, ProviderError} from '../public/breach-client.js';
export const securityHeaders={'X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer','X-Frame-Options':'DENY','Cache-Control':'no-store','Content-Security-Policy':"default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self' https://api.xposedornot.com https://haveibeenpwned.com https://api.pwnedpasswords.com; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"};
const json=(status,data,extra={})=>Response.json(data,{status,headers:{...securityHeaders,...extra}});
const hibpEnabled=env=>env.ENABLE_LIVE_LOOKUP==='true'&&/^[a-f0-9]{32}$/i.test(env.HIBP_API_KEY||'');
export function createApi({env={},fetcher=fetch}={}){
  const limits=new Map();let minute=-1,total=0,catalogue=null,catalogueTime=0,pending=null;
  const cache=new Map();const cacheKey=crypto.subtle.generateKey({name:'HMAC',hash:'SHA-256'},false,['sign']);
  async function cacheId(email,fallback){const sig=await crypto.subtle.sign('HMAC',await cacheKey,new TextEncoder().encode(email+'|'+fallback));return Array.from(new Uint8Array(sig),x=>x.toString(16).padStart(2,'0')).join('');}
  function allowed(ip){const now=Math.floor(Date.now()/60000);if(now!==minute){minute=now;total=0;limits.clear();}const n=limits.get(ip)||0;if(n>=3||total>=10)return false;limits.set(ip,n+1);total++;return true;}
  async function readBody(request){
    const reader=request.body?.getReader();if(!reader)throw new ProviderError('Missing request body.',400);
    const decoder=new TextDecoder();let value='',length=0;
    while(true){const {value:chunk,done}=await reader.read();if(done)break;length+=chunk.byteLength;if(length>2048){await reader.cancel();throw new ProviderError('Request too large.',413);}value+=decoder.decode(chunk,{stream:true});}value+=decoder.decode();
    try{return JSON.parse(value);}catch{throw new ProviderError('Invalid JSON request.',400);}
  }
  return async function handle(request,ip='local'){
    const path=new URL(request.url).pathname;
    if(path==='/api/status'&&request.method==='GET')return json(200,{version:'2.0.0',freeProvider:'XposedOrNot',proxyAvailable:true,leakcheckFallback:true,cacheSeconds:3600,hibpAvailable:hibpEnabled(env)});
    if(path==='/api/catalogue'&&request.method==='GET'){
      try{if(catalogue&&Date.now()-catalogueTime<3600000)return json(200,catalogue);
        if(!pending)pending=getPublicCatalogue(fetcher).then(data=>{catalogue=data;catalogueTime=Date.now();return data;}).finally(()=>pending=null);
        return json(200,await pending);
      }catch{if(catalogue)return json(200,{...catalogue,cached:true});return json(503,{message:'Public breach catalogue unavailable.'});}
    }
    if(path==='/api/check'){
      if(request.method!=='POST')return json(405,{message:'Use POST for an email check.'},{Allow:'POST'});
      const origin=request.headers.get('origin');
      if((origin&&origin!==new URL(request.url).origin)||(request.headers.get('sec-fetch-site')&&!['same-origin','none'].includes(request.headers.get('sec-fetch-site'))))return json(403,{message:'Cross-origin requests are not permitted.'});
      if(!request.headers.get('content-type')?.startsWith('application/json'))return json(415,{message:'JSON required.'});
      try{
        const input=await readBody(request);const email=typeof input?.email==='string'?input.email.trim().toLowerCase():'';
        if(!validEmail(email)||input.consent!==true)return json(400,{message:'Enter a valid email and confirm authorized use.'});
        const provider=input.provider||'xon';if(!['xon','hibp'].includes(provider))return json(400,{message:'Unknown provider.'});
        if(!allowed(ip))return json(429,{message:'Too many checks. Please wait a minute.'},{'Retry-After':'60'});
        if(provider==='xon'){
          const fallback=input.allowFallback===true;
          const key=input.allowCache===true?await cacheId(email,fallback):null;
          const now=Date.now();for(const [id,entry] of cache){if(entry.expires<=now)cache.delete(id);}
          if(key&&cache.has(key))return json(200,{...cache.get(key).data,cached:true});
          const data=await checkFreeEmail(email,{fetcher,allowFallback:fallback});
          if(key){if(cache.size>=200)cache.delete(cache.keys().next().value);cache.set(key,{data,expires:now+3600000});}
          return json(200,{...data,cached:false});
        }
        if(!hibpEnabled(env))return json(503,{message:'HIBP is not configured. Choose the free XposedOrNot option; no subscription key is needed for it.'});
        const r=await fetcher('https://haveibeenpwned.com/api/v3/breachedaccount/'+encodeURIComponent(email)+'?truncateResponse=false',{headers:{'User-Agent':'MABRIG-BreachCheck/2.0','hibp-api-key':env.HIBP_API_KEY,Accept:'application/json'},signal:AbortSignal.timeout(15000),redirect:'error'});
        if(r.status===404)return json(200,{status:'no_matches',records:[],provider:'Have I Been Pwned',checkedAt:new Date().toISOString()});
        if(!r.ok)return json(r.status===429?429:503,{message:'HIBP is unavailable, rate limited or requires a valid subscription. No conclusion can be drawn.'});
        const data=await r.json();if(!Array.isArray(data)||data.some(b=>!b||typeof b.Name!=='string'||!Array.isArray(b.DataClasses)))throw new Error('Unexpected provider data');
        return json(200,{status:data.length?'matches':'no_matches',records:data.map(project),provider:'Have I Been Pwned',checkedAt:new Date().toISOString()});
      }catch(e){return json(e instanceof ProviderError?e.status:503,{message:e instanceof ProviderError?e.message:'Search unavailable. No conclusion can be drawn.'});}
    }
    return json(404,{message:'API route not found.'});
  };
}
