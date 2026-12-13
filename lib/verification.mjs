import {checkXon,validEmail,ProviderError} from '../public/breach-client.js';
const HOUR=3600000,DAY=24*HOUR,TTL=10*60000;
const encoder=new TextEncoder();
const hex=bytes=>Array.from(new Uint8Array(bytes),x=>x.toString(16).padStart(2,'0')).join('');
const random=()=>hex(crypto.getRandomValues(new Uint8Array(16)));
// Rejection sampling avoids modulo bias. Preserve leading zeroes as text.
export function generateCode(){const values=new Uint32Array(1);do{crypto.getRandomValues(values);}while(values[0]>=4294000000);return String(values[0]%1000000).padStart(6,'0');}
export const validCode=value=>typeof value==='string'&&/^[0-9]{6}$/.test(value);
const reply=(status,data,extra={})=>Response.json(data,{status,headers:{'Cache-Control':'no-store','Referrer-Policy':'no-referrer','X-Content-Type-Options':'nosniff',...extra}});
const unavailable=(code='VERIFY_INTERNAL')=>reply(503,{code,message:'Verification or lookup unavailable. Diagnostic: '+code+'. No conclusion can be drawn.'});
const limited=()=>reply(429,{message:'Temporary verification or lookup limit reached. Try again later.'},{'Retry-After':'60'});
export const configured=env=>Boolean(env.TURNSTILE_SITE_KEY&&env.TURNSTILE_SECRET_KEY&&env.RESEND_API_KEY&&env.VERIFY_FROM&&env.VERIFY_HMAC_SECRET?.length>=32&&env.ALLOWED_HOSTS);
export function hostAllowed(host,env){return String(env.ALLOWED_HOSTS||'').split(',').map(x=>x.trim()).includes(host);}
async function hmac(env,value){const key=await crypto.subtle.importKey('raw',encoder.encode(env.VERIFY_HMAC_SECRET),{name:'HMAC',hash:'SHA-256'},false,['sign']);return hex(await crypto.subtle.sign('HMAC',key,encoder.encode(value)));}
function same(a,b){if(typeof a!=='string'||typeof b!=='string'||a.length!==b.length)return false;let diff=0;for(let i=0;i<a.length;i++)diff|=a.charCodeAt(i)^b.charCodeAt(i);return diff===0;}
export function prune(state,now){state.events=state.events.filter(e=>e.t>now-DAY);for(const id of Object.keys(state.challenges))if(state.challenges[id].expires<=now)delete state.challenges[id];return state;}
export function reserveSend(state,now,email,ip){prune(state,now);const sends=state.events.filter(e=>e.kind==='send');if(sends.length>=80||sends.filter(e=>e.t>now-HOUR).length>=20||sends.filter(e=>e.ip===ip&&e.t>now-HOUR).length>=5||sends.filter(e=>e.email===email&&e.t>now-HOUR).length>=2||sends.some(e=>e.email===email&&e.t>now-60000))return false;state.events.push({kind:'send',t:now,email,ip});return true;}
export function redeem(state,now,id,email,proof){prune(state,now);const c=state.challenges[id];if(!c||c.email!==email)return 'invalid';if(!same(c.proof,proof)){if(++c.attempts>=5)delete state.challenges[id];return 'invalid';}
 const checks=state.events.filter(e=>e.kind==='check');if(checks.length>=80||checks.filter(e=>e.t>now-HOUR).length>=20||checks.some(e=>e.t>now-1000))return 'limited';
 delete state.challenges[id];state.events.push({kind:'check',t:now});return 'ok';}
export class VerificationGate{
 constructor(ctx,env){this.ctx=ctx;this.env=env;}
 async transaction(fn){const result=await this.ctx.storage.transaction(async tx=>{const state=await tx.get('state')||{events:[],challenges:{}};const result=fn(state);await tx.put('state',state);return result;});if(!await this.ctx.storage.getAlarm())await this.ctx.storage.setAlarm(Date.now()+TTL);return result;}
 async alarm(){await this.ctx.storage.transaction(async tx=>{const state=prune(await tx.get('state')||{events:[],challenges:{}},Date.now());if(state.events.length||Object.keys(state.challenges).length)await tx.put('state',state);else await tx.delete('state');});const state=await this.ctx.storage.get('state');if(state)await this.ctx.storage.setAlarm(Date.now()+TTL);}
 async fetch(request){let stage='VERIFY_CONFIGURATION';try{
 const env=this.env;if(!configured(env))return unavailable('VERIFY_CONFIGURATION');const url=new URL(request.url);const host=url.hostname;
 if(!hostAllowed(host,env)||request.method!=='POST'||request.headers.get('origin')!==url.origin||!request.headers.get('content-type')?.startsWith('application/json'))return reply(403,{message:'Invalid request.'});
 stage='VERIFY_REQUEST';const reader=request.body?.getReader();if(!reader)return reply(400,{message:'Missing request.'});let size=0,raw='';const decoder=new TextDecoder();while(true){const {done,value}=await reader.read();if(done)break;size+=value.length;if(size>4096){await reader.cancel();return reply(413,{message:'Request too large.'});}raw+=decoder.decode(value,{stream:true});}raw+=decoder.decode();let input;try{input=JSON.parse(raw);}catch{return reply(400,{message:'Invalid JSON.'});}
 const email=typeof input?.email==='string'?input.email.trim().toLowerCase():'';
 if(!validEmail(email)||input.consent!==true)return reply(400,{message:'Enter your email and confirm consent.'});
 stage='VERIFY_CRYPTO';const emailId=await hmac(env,'email:'+email);const ip=await hmac(env,'ip:'+(request.headers.get('CF-Connecting-IP')||'unknown'));
 if(url.pathname==='/api/verify/start'){
  if(typeof input.token!=='string'||input.token.length>2048||!input.token)return reply(400,{message:'Complete the security challenge.'});
  stage='TURNSTILE_NETWORK';const v=await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify',{method:'POST',body:new URLSearchParams({secret:env.TURNSTILE_SECRET_KEY,response:input.token}),signal:AbortSignal.timeout(10000),redirect:'error'});
  if(!v.ok)return unavailable('TURNSTILE_HTTP_'+v.status);stage='TURNSTILE_RESPONSE';const verification=await v.json();if(verification.success!==true||verification.hostname!==host||verification.action!=='breach_verify')return reply(403,{message:'Security challenge failed. Try again.'});
  stage='VERIFY_CRYPTO';const id=random(),code=generateCode(),proof=await hmac(env,'proof:'+id+':'+code),now=Date.now();
  stage='VERIFY_STORAGE';const accepted=await this.transaction(state=>{if(!reserveSend(state,now,emailId,ip))return false;state.challenges[id]={email:emailId,proof,attempts:0,expires:now+TTL};return true;});if(!accepted)return limited();
  let deliveryError='RESEND_NETWORK';try{const sent=await fetch('https://api.resend.com/emails',{method:'POST',headers:{Authorization:'Bearer '+env.RESEND_API_KEY,'Content-Type':'application/json'},body:JSON.stringify({from:env.VERIFY_FROM,to:[email],subject:'MABRIG BreachCheck verification',text:'Your six-digit verification code is '+code+'. It expires in 10 minutes. If you did not request this, ignore this email.'}),signal:AbortSignal.timeout(10000),redirect:'error'});if(!sent.ok){deliveryError='RESEND_HTTP_'+sent.status;throw Error('send failed');}}catch{stage='VERIFY_STORAGE_CLEANUP';await this.transaction(state=>{delete state.challenges[id];});return unavailable(deliveryError);}
  return reply(200,{challengeId:id,message:'Verification code sent. Check your inbox.'});
 }
 if(url.pathname==='/api/check'){
  if(!/^[a-f0-9]{32}$/.test(input.challengeId||'')||!validCode(input.code))return reply(400,{message:'Enter the six-digit verification code.'});
  const proof=await hmac(env,'proof:'+input.challengeId+':'+input.code);
  stage='VERIFY_STORAGE';const result=await this.transaction(state=>redeem(state,Date.now(),input.challengeId,emailId,proof));if(result==='limited')return limited();if(result!=='ok')return reply(403,{message:'Invalid, expired or already used verification code.'});
  try{return reply(200,await checkXon(email));}catch(e){return reply(e instanceof ProviderError?e.status:503,{message:e instanceof ProviderError?e.message:'Lookup unavailable. No conclusion can be drawn.'},e?.status===429?{'Retry-After':'60'}:{});}
 }
 return reply(404,{message:'Not found.'});
 }catch{return unavailable(stage);}}
}
