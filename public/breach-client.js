// Dependency-free browser/Worker adapter, informed by the official XposedOrNot
// SDK and API contracts. See docs/API_PROVIDERS.md and THIRD_PARTY_NOTICES.md.
export const XON_URL = 'https://api.xposedornot.com/v1/check-email/';
export const HIBP_CATALOGUE_URL = 'https://haveibeenpwned.com/api/v3/breaches';
export const validEmail = value => typeof value === 'string' && value.length <= 254 && /^[^\s@<>]+@[^\s@<>]+\.[^\s@<>]+$/.test(value);
const text = value => typeof value === 'string' ? value : '';
const count = value => value !== null && value !== '' && Number.isFinite(Number(value)) && Number(value) >= 0 ? Number(value) : null;
const plainText = value => text(value).replace(/<[^>]*>/g, '').replace(/&amp;/g, '&').replace(/&quot;/g, '"').replace(/&#39;/g, "'");
export class ProviderError extends Error {
  constructor(message, status = 503) { super(message); this.name = 'ProviderError'; this.status = status; }
}
export const project = b => ({name:text(b.Name),title:text(b.Title || b.Name),domain:text(b.Domain),date:text(b.BreachDate),count:count(b.PwnCount),classes:Array.isArray(b.DataClasses)?b.DataClasses.filter(x=>typeof x==='string'):[],verified:b.IsVerified===true,description:plainText(b.Description)});
export function normalizeXon(data, status = 200) {
  // The upstream API can use 404 + status:failed for INTERNAL ERRORS.
  // Never turn a generic 404, an HTML page, or a failed status into a clean check.
  if (!data || typeof data !== 'object' || data.status === 'failed' || data.status === 'error') throw new ProviderError('The provider could not complete the search. No conclusion can be drawn.');
  if ([200,404].includes(status) && data.Error === 'Not found' && data.email === null) return {status:'no_matches',records:[],provider:'XposedOrNot'};
  if (status !== 200 || data.status !== 'success' || !Array.isArray(data.breaches) || !data.breaches.length || !data.breaches.every(group => Array.isArray(group) && group.every(name => typeof name === 'string' && name.trim()))) throw new ProviderError('The provider returned an unexpected response. No conclusion can be drawn.');
  const names = [...new Set(data.breaches.flat())];
  if (!names.length) throw new ProviderError('The provider returned an incomplete response. Please try later.');
  const details = Array.isArray(data.breach_details) ? data.breach_details : [];
  const byName = new Map(details.filter(b => b && typeof b.name==='string').map(b => [b.name,b]));
  const records = names.map(name => { const b=byName.get(name); return {name,title:name,domain:text(b?.company?.name),date:text(b?.breach_date),count:count(b?.records_exposed),classes:Array.isArray(b?.exposed_data)?b.exposed_data.filter(x=>typeof x==='string'):[],verified:b?.security?.is_verified===true,description:plainText(b?.description)}; });
  return {status:'matches',records,provider:'XposedOrNot'};
}
export async function checkXon(value, fetcher = fetch) {
  const email=typeof value==='string'?value.trim().toLowerCase():'';
  if (!validEmail(email)) throw new ProviderError('Enter a valid email address.',400);
  let response;
  try { response=await fetcher(XON_URL+encodeURIComponent(email)+'?details=true',{method:'GET',mode:'cors',credentials:'omit',cache:'no-store',referrerPolicy:'no-referrer',headers:{Accept:'application/json'},signal:AbortSignal.timeout(20000),redirect:'error'}); }
  catch { throw new ProviderError('Could not reach XposedOrNot. Check your connection or try again later. No result was produced.'); }
  if(response.status===429)throw new ProviderError('The free provider limit has been reached. Wait for the hourly or daily limit to reset. No result was produced.',429);
  if(![200,404].includes(response.status))throw new ProviderError('XposedOrNot is temporarily unavailable. No conclusion can be drawn.');
  let data;try{data=await response.json();}catch{throw new ProviderError('The provider returned unreadable data. No conclusion can be drawn.');}
  return {...normalizeXon(data,response.status),checkedAt:new Date().toISOString()};
}
export async function getPublicCatalogue(fetcher = fetch) {
  let r; try { r=await fetcher(HIBP_CATALOGUE_URL,{credentials:'omit',mode:'cors',referrerPolicy:'no-referrer',headers:{Accept:'application/json'},signal:AbortSignal.timeout(20000)}); } catch {throw new ProviderError('The public breach catalogue could not be reached. Please retry later.');}
  if(!r.ok)throw new ProviderError('The public breach catalogue is unavailable. Please retry later.',r.status===429?429:503);
  let data;try{data=await r.json();}catch{throw new ProviderError('The public catalogue returned unreadable data.');}
  if(!Array.isArray(data)||data.some(b=>!b||typeof b.Name!=='string'||!Array.isArray(b.DataClasses)))throw new ProviderError('The public catalogue returned an unexpected response.');
  return {records:data.map(project).sort((a,b)=>b.date.localeCompare(a.date)),asOf:new Date().toISOString(),provider:'Have I Been Pwned',cached:false};
}

export function normalizeLeakCheck(data) {
  if(!data || data.success!==true || !Number.isSafeInteger(data.found) || data.found<0 || (data.found>0 && (!Array.isArray(data.sources)||!data.sources.length||data.sources.some(s=>!s||typeof s.name!=='string')))) throw new ProviderError('LeakCheck returned an incomplete or failed response. No conclusion can be drawn.');
  // fields is an AGGREGATE across matches, not a per-breach list.
  const records=(Array.isArray(data.sources)?data.sources:[]).map(s=>({name:s.name,title:s.name,domain:'',date:text(s.date),count:null,classes:[],verified:false,description:'LeakCheck Public identifies this source but does not provide per-source data categories or incident account totals.'}));
  if(data.found===0&&records.length)throw new ProviderError('LeakCheck returned an inconsistent result.');
  return {status:data.found>0?'matches':'no_matches',records,provider:'LeakCheck Public',aggregateClasses:Array.isArray(data.fields)?data.fields.filter(s=>typeof s==='string'):[],matchedRecords:data.found,checkedAt:new Date().toISOString()};
}
export async function checkLeakCheck(value,fetcher=fetch){
  const email=typeof value==='string'?value.trim().toLowerCase():'';
  if(!validEmail(email))throw new ProviderError('Enter a valid email address.',400);
  // LeakCheck documents SHA-256 truncated to 24 hex characters for email lookup.
  const digest=await crypto.subtle.digest('SHA-256',new TextEncoder().encode(email));
  const hash=Array.from(new Uint8Array(digest),x=>x.toString(16).padStart(2,'0')).join('').slice(0,24);
  let r;try{r=await fetcher('https://leakcheck.io/api/public?check='+hash,{headers:{Accept:'application/json'},signal:AbortSignal.timeout(15000),redirect:'error',cache:'no-store'});}catch{throw new ProviderError('The fallback provider could not be reached. No result was produced.');}
  if(!r.ok)throw new ProviderError('LeakCheck is unavailable or rate limited. No result was produced.',r.status===429?429:503);
  let data;try{data=await r.json();}catch{throw new ProviderError('LeakCheck returned unreadable data.');}return normalizeLeakCheck(data);
}
export async function checkFreeEmail(email,{fetcher=fetch,allowFallback=false}={}){
  try{return await checkXon(email,fetcher);}catch(error){
    if(!allowFallback || !(error instanceof ProviderError) || error.status!==429)throw error;
    return {...await checkLeakCheck(email,fetcher),fallback:true,notice:'XposedOrNot was rate limited. These results are from LeakCheck Public only; the providers have different coverage.'};
  }
}

export async function checkPassword(password,fetcher=fetch){
  if(typeof password!=='string'||!password.length||password.length>1024)throw new ProviderError('Enter a password of 1–1,024 characters.',400);
  if(!globalThis.crypto?.subtle)throw new ProviderError('Password checks require HTTPS and a browser with Web Crypto.');
  const bytes=new TextEncoder().encode(password);
  const digest=await crypto.subtle.digest('SHA-1',bytes);bytes.fill(0);
  const hash=Array.from(new Uint8Array(digest),x=>x.toString(16).padStart(2,'0')).join('').toUpperCase();
  let r;try{r=await fetcher('https://api.pwnedpasswords.com/range/'+hash.slice(0,5),{headers:{'Add-Padding':'true'},credentials:'omit',cache:'no-store',referrerPolicy:'no-referrer',signal:AbortSignal.timeout(15000),redirect:'error'});}catch{throw new ProviderError('The password check could not be completed. No conclusion can be drawn.');}
  if(!r.ok)throw new ProviderError('Pwned Passwords is unavailable. No conclusion can be drawn.');
  const rows=(await r.text()).trim().split(/\r?\n/);if(!rows.length||rows.some(row=>!/^([A-F0-9]{35}):\d+$/i.test(row)))throw new ProviderError('The password provider returned invalid data.');
  const match=rows.find(row=>row.slice(0,35).toUpperCase()===hash.slice(5));
  const occurrences=match?Number(match.split(':')[1]):0;
  return {found:occurrences>0,occurrences};
}
