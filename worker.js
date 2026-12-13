import {createApi} from './lib/api.mjs';
import {VerificationGate,configured,hostAllowed} from './lib/verification.mjs';
export {VerificationGate};
let handler;
const headers={'Cache-Control':'no-store','Referrer-Policy':'no-referrer','X-Content-Type-Options':'nosniff'};
export default {async fetch(request,env){
 const url=new URL(request.url),path=url.pathname;
 if(path==='/api/status')return Response.json({version:'2.1.0-preview',proxyAvailable:true,ownershipRequired:true,verificationReady:configured(env)&&hostAllowed(url.hostname,env)&&Boolean(env.VERIFICATION_GATE),turnstileSiteKey:env.TURNSTILE_SITE_KEY||null},{headers});
 if(path==='/api/check'||path==='/api/verify/start'){
  if(!configured(env)||!env.VERIFICATION_GATE||!hostAllowed(url.hostname,env))return Response.json({message:'Email verification is not configured. No lookup was made.'},{status:503,headers});
  return env.VERIFICATION_GATE.get(env.VERIFICATION_GATE.idFromName('global-v1')).fetch(request);
 }
 if(path==='/api/catalogue'){handler ||= createApi({env});return handler(request);}
 if(path.startsWith('/api/'))return Response.json({message:'Not found.'},{status:404,headers});
 const asset=await env.ASSETS.fetch(request);const h=new Headers(asset.headers);h.set('Referrer-Policy','no-referrer');h.set('X-Content-Type-Options','nosniff');h.set('Content-Security-Policy',"default-src 'self'; script-src 'self' https://challenges.cloudflare.com; frame-src https://challenges.cloudflare.com; connect-src 'self' https://challenges.cloudflare.com https://api.pwnedpasswords.com https://haveibeenpwned.com; style-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'");return new Response(asset.body,{status:asset.status,statusText:asset.statusText,headers:h});
}};
