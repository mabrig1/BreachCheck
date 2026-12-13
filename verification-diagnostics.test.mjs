import test from 'node:test';
import assert from 'node:assert/strict';
import {VerificationGate,generateCode,validCode} from './lib/verification.mjs';
const env={TURNSTILE_SITE_KEY:'mock',TURNSTILE_SECRET_KEY:'mock',RESEND_API_KEY:'mock',VERIFY_FROM:'Test <verify@example.com>',VERIFY_HMAC_SECRET:'x'.repeat(44),ALLOWED_HOSTS:'example.com'};
const request=()=>new Request('https://example.com/api/verify/start',{method:'POST',headers:{origin:'https://example.com','content-type':'application/json'},body:JSON.stringify({email:'test@example.com',consent:true,token:'mock-token'})});
function storage(fail=false){let state,alarm;const obj={get:async()=>structuredClone(state),put:async(_,v)=>{state=structuredClone(v)},getAlarm:async()=>alarm,setAlarm:async v=>{alarm=v},transaction:async fn=>{if(fail)throw Error('private storage exception');return fn(obj)}};return obj;}
test('Turnstile upstream HTTP diagnostic is sanitized',async t=>{t.mock.method(globalThis,'fetch',async()=>new Response('private detail',{status:503}));const r=await new VerificationGate({storage:storage()},env).fetch(request());const d=await r.json();assert.equal(r.status,503);assert.equal(d.code,'TURNSTILE_HTTP_503');assert.ok(!JSON.stringify(d).includes('private detail'));});
test('storage failure is distinguished from email delivery',async t=>{const mock=t.mock.method(globalThis,'fetch',async()=>Response.json({success:true,hostname:'example.com',action:'breach_verify'}));const r=await new VerificationGate({storage:storage(true)},env).fetch(request());assert.equal((await r.json()).code,'VERIFY_STORAGE');assert.equal(mock.mock.callCount(),1);});
test('Resend rejection reports only HTTP status',async t=>{t.mock.method(globalThis,'fetch',async url=>String(url).includes('siteverify')?Response.json({success:true,hostname:'example.com',action:'breach_verify'}):new Response('private API response',{status:401}));const r=await new VerificationGate({storage:storage()},env).fetch(request());const d=await r.json();assert.equal(d.code,'RESEND_HTTP_401');assert.ok(!JSON.stringify(d).includes('private API response'));});
test('successful mock delivery retains ownership challenge',async t=>{t.mock.method(globalThis,'fetch',async url=>String(url).includes('siteverify')?Response.json({success:true,hostname:'example.com',action:'breach_verify'}):Response.json({id:'mock'}));const db=storage();const r=await new VerificationGate({storage:db},env).fetch(request());assert.equal(r.status,200);const d=await r.json();assert.match(d.challengeId,/^[a-f0-9]{32}$/);const state=await db.get('state');assert.ok(state.challenges[d.challengeId]);assert.ok(!JSON.stringify(state).includes('test@example.com'));});

test('OTP generation preserves leading zeroes and avoids modulo bias',t=>{let n=0;t.mock.method(crypto,'getRandomValues',values=>{values[0]=n++===0?4294967295:42;return values;});assert.equal(generateCode(),'000042');assert.equal(n,2);assert.equal(validCode('000042'),true);for(const invalid of [42,'12345','1234567','abcdef','12345a',' 123456',null])assert.equal(validCode(invalid),false);});
test('six-digit email code works once and only for its verified email',async t=>{
 let otp='',lookups=0;
 t.mock.method(globalThis,'fetch',async(url,options)=>{
  if(String(url).includes('siteverify'))return Response.json({success:true,hostname:'example.com',action:'breach_verify'});
  if(String(url).includes('api.resend.com')){const body=JSON.parse(options.body);otp=body.text.match(/six-digit verification code is ([0-9]{6})\./)?.[1];assert.match(otp,/^[0-9]{6}$/);return Response.json({id:'mock'});}
  if(String(url).includes('api.xposedornot.com')){lookups++;return Response.json({Error:'Not found',email:null},{status:404});}
  throw Error('unexpected endpoint');
 });
 const db=storage(),gate=new VerificationGate({storage:db},env),start=await gate.fetch(request());assert.equal(start.status,200);const {challengeId}=await start.json();
 const check=(email,code)=>gate.fetch(new Request('https://example.com/api/check',{method:'POST',headers:{origin:'https://example.com','content-type':'application/json'},body:JSON.stringify({email,consent:true,challengeId,code})}));
 assert.equal((await check('test@example.com','ABC123')).status,400);
 assert.equal((await check('other@example.com',otp)).status,403);
 assert.equal((await check('test@example.com',otp==='000000'?'111111':'000000')).status,403);
 const result=await check('test@example.com',otp);assert.equal(result.status,200);assert.equal((await result.json()).status,'no_matches');assert.equal(lookups,1);
 assert.equal((await check('test@example.com',otp)).status,403);assert.equal(lookups,1);
});
