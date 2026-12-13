import http from 'node:http';
import {readFile} from 'node:fs/promises';
import {fileURLToPath} from 'node:url';

export const validEmail = value => typeof value === 'string' && value.length <= 254 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value);
export const project = b => ({name:String(b.Name ?? ''),title:String(b.Title ?? b.Name ?? ''),domain:String(b.Domain ?? ''),date:String(b.BreachDate ?? ''),count:Number(b.PwnCount ?? 0),classes:Array.isArray(b.DataClasses)?b.DataClasses.map(String):[],verified:b.IsVerified===true});
export const lookupStatus = status => status===404?'no_matches':status===200?'matches':'unavailable';
const base='https://haveibeenpwned.com/api/v3/';
const common={'User-Agent':'MABRIG-BreachCheck/1.0','Accept':'application/json'};
const headers={'X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer','X-Frame-Options':'DENY','Cache-Control':'no-store','Content-Security-Policy':"default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"};
const limits=new Map();
let globalWindow=0,globalCount=0,catalogue=null,catalogueTime=0,cataloguePending=null;
function allowed(ip){
 const now=Date.now(), minute=Math.floor(now/60000);
 if(globalWindow!==minute){globalWindow=minute;globalCount=0;limits.clear();}
 const count=limits.get(ip)||0;
 if(count>=3||globalCount>=10)return false;
 limits.set(ip,count+1);globalCount++;return true;
}
const json=(res,status,data)=>{res.writeHead(status,{...headers,'Content-Type':'application/json; charset=utf-8'});res.end(JSON.stringify(data));};
async function body(req){
 let chunks=[],size=0;
 for await(const chunk of req){size+=chunk.length;if(size>2048)throw Error('Request too large');chunks.push(chunk);}
 return JSON.parse(Buffer.concat(chunks).toString('utf8'));
}
async function upstream(path, key){
 return fetch(base+path,{headers:{...common,...(key?{'hibp-api-key':key}:{})},signal:AbortSignal.timeout(10000),redirect:'error'});
}
async function getCatalogue(){
 if(catalogue && Date.now()-catalogueTime<3600000)return {records:catalogue,cached:false,asOf:new Date(catalogueTime).toISOString()};
 if(!cataloguePending)cataloguePending=(async()=>{try{
 const r=await upstream('breaches');if(!r.ok)throw Error('Provider unavailable');
 const data=await r.json();if(!Array.isArray(data))throw Error('Unexpected response');
 catalogue=data.map(project);catalogueTime=Date.now();
 return {records:catalogue,cached:false,asOf:new Date(catalogueTime).toISOString()};
 }catch(e){if(catalogue)return {records:catalogue,cached:true,asOf:new Date(catalogueTime).toISOString()};throw e;}finally{cataloguePending=null;}})();
 return cataloguePending;
}
const assets={'/':['index.html','text/html'],'/style.css':['style.css','text/css'],'/app.js':['app.js','text/javascript']};
export function createServer(){
 return http.createServer(async(req,res)=>{
 try{
 const path=new URL(req.url,'http://localhost').pathname;
 if(req.method==='GET'&&Object.hasOwn(assets,path)){
 const [name,type]=assets[path];const data=await readFile(new URL('./public/'+name,import.meta.url));res.writeHead(200,{...headers,'Content-Type':type+'; charset=utf-8'});return res.end(data);}
 if(req.method==='GET'&&path==='/api/catalogue'){
 try{return json(res,200,await getCatalogue());}catch{return json(res,503,{message:'Breach catalogue unavailable. Please retry later.'});}}
 if(req.method==='POST'&&path==='/api/check'){
 if(req.headers['sec-fetch-site'] && !['same-origin','none'].includes(req.headers['sec-fetch-site']))return json(res,403,{message:'Cross-origin requests are not permitted.'});
 if(!String(req.headers['content-type']).startsWith('application/json'))return json(res,415,{message:'JSON required.'});
 if(!allowed(req.socket.remoteAddress||'unknown'))return json(res,429,{message:'Too many checks. Try again later.'});
 let input;try{input=await body(req);}catch{return json(res,400,{message:'Invalid request.'});}
 const email=typeof input?.email==='string'?input.email.trim():'';
 if(!validEmail(email)||input?.consent!==true)return json(res,400,{message:'Enter a valid email and confirm authorized use.'});
 if(process.env.ENABLE_LIVE_LOOKUP!=='true'||!process.env.HIBP_API_KEY)return json(res,503,{message:'Live account search is not configured. Try the fictional sample report.'});
 try{
 const r=await upstream('breachedaccount/'+encodeURIComponent(email)+'?truncateResponse=false',process.env.HIBP_API_KEY);
 const status=lookupStatus(r.status);
 if(status==='no_matches')return json(res,200,{status,records:[]});
 if(status==='unavailable')return json(res,r.status===429?429:503,{message:'Breach provider unavailable or rate limited. No conclusion can be drawn.'});
 const data=await r.json();if(!Array.isArray(data))throw Error('Unexpected response');
 return json(res,200,{status:'matches',records:data.map(project)});
 }catch{return json(res,503,{message:'Search unavailable. No conclusion can be drawn.'});}}
 return json(res,404,{message:'Not found.'});
 }catch{return json(res,500,{message:'Service error.'});}
 });
}
if(process.argv[1]===fileURLToPath(import.meta.url))createServer().listen(Number(process.env.PORT||3000),'0.0.0.0',()=>console.log('BreachCheck ready'));
