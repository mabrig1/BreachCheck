import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
test('Worker opts into redirect error support on its pinned compatibility date',()=>{const config=JSON.parse(readFileSync(new URL('./wrangler.jsonc',import.meta.url),'utf8'));assert.ok(config.compatibility_date>='2026-12-22'||config.compatibility_flags?.includes('fetch_redirect_error'));assert.equal(config.keep_vars,true);assert.equal(config.observability.enabled,false);});
