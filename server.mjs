import http from 'node:http';
import {readFile} from 'node:fs/promises';
import {fileURLToPath} from 'node:url';
import {createApi,securityHeaders} from './lib/api.mjs';
export {validEmail,project} from './public/breach-client.js';
export const lookupStatus=status=>status===404?'no_matches':status===200?'matches':'unavailable';
const assets={'/':['index.html','text/html'],'/style.css':['style.css','text/css'],'/app.js':['app.js','text/javascript'],'/breach-client.js':['breach-client.js','text/javascript']};
export function createServer(options={}){
 const api=createApi({env:options.env||process.env,fetcher:options.fetcher||fetch});
 return http.createServer(async(req,res)=>{
  try{
   const url=new URL(req.url,'http://'+(req.headers.host||'localhost'));
   if(req.method==='GET'&&Object.hasOwn(assets,url.pathname)){
    const [file,type]=assets[url.pathname];res.writeHead(200,{...securityHeaders,'Content-Type':type+'; charset=utf-8'});return res.end(await readFile(new URL('./public/'+file,import.meta.url)));
   }
   const options={method:req.method,headers:req.headers};
   if(!['GET','HEAD'].includes(req.method)){options.body=req;options.duplex='half';}
   const response=await api(new Request(url,options),req.socket.remoteAddress||'unknown');
   res.writeHead(response.status,Object.fromEntries(response.headers));res.end(Buffer.from(await response.arrayBuffer()));
  }catch{res.writeHead(500,{...securityHeaders,'Content-Type':'application/json'});res.end(JSON.stringify({message:'Service error. No conclusion can be drawn.'}));}
 });
}
if(process.argv[1]===fileURLToPath(import.meta.url))createServer().listen(Number(process.env.PORT||3000),'0.0.0.0',()=>console.log('BreachCheck ready'));
