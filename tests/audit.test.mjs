import {test} from 'node:test';
import assert from 'node:assert/strict';
import {audit} from '../audit.mjs';
test('reports headers and endpoint status without claiming vulnerabilities', async () => {
  const visited = [];
  const result = await audit('https://example.test/blog/', async (url, options) => {
    visited.push(url.href);
    assert.equal(options.redirect, 'manual');
    return new Response(null, {status: url.pathname.endsWith('xmlrpc.php') ? 405 : 200, headers: {'x-content-type-options':'nosniff'}});
  });
  assert.deepEqual(visited, ['https://example.test/blog/','https://example.test/blog/wp-json/','https://example.test/blog/xmlrpc.php']);
  assert.equal(result.checks.find(c=>c.name==='x-content-type-options').status,'pass');
  assert.equal(result.checks.find(c=>c.name==='content-security-policy').status,'review');
  assert.equal(result.checks.find(c=>c.name==='xmlrpc.php').detail,'HTTP 405');
});
test('rejects unsupported protocol and embedded credentials', async()=>{
  await assert.rejects(()=>audit('file:///tmp/test'), /HTTP/);
  await assert.rejects(()=>audit('https://user:secret@example.test'), /credentials/);
});
test('endpoint failure stays unknown', async()=>{
  const r=await audit('http://example.test/', async url=>{
    if(url.pathname==='/wp-json/') throw new Error('timeout');
    return new Response(null,{status:200});
  });
  assert.equal(r.checks.find(c=>c.name==='wp-json/').status,'unknown');
});

test('canonicalizes subdirectory URLs and rejects query or fragment', async () => {
  const visited = [];
  const fetcher = async url => { visited.push(url.href); return new Response(null, {status: 200}); };
  await audit('https://example.test/blog', fetcher);
  assert.deepEqual(visited, ['https://example.test/blog/','https://example.test/blog/wp-json/','https://example.test/blog/xmlrpc.php']);
  for (const suffix of ['?token=synthetic', '#section']) {
    await assert.rejects(() => audit('https://example.test/blog'+suffix, fetcher), /canonical/);
  }
  assert.equal(visited.length, 3);
});
