import {createApi} from './lib/api.mjs';
let handler;
export default {
  fetch(request, env) {
    if (new URL(request.url).pathname.startsWith('/api/')) {
      handler ||= createApi({env});
      return handler(request, request.headers.get('CF-Connecting-IP') || 'unknown');
    }
    return env.ASSETS.fetch(request);
  }
};
