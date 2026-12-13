import {createApi} from '../../lib/api.mjs';
let handler;
export function onRequest(context){
  handler ||= createApi({env:context.env});
  return handler(context.request,context.request.headers.get('CF-Connecting-IP')||'unknown');
}
