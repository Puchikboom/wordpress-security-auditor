import { pathToFileURL } from 'node:url';
const request = async (url, fetcher) => {
  const response = await fetcher(url, { redirect: 'manual', signal: AbortSignal.timeout(8000) });
  await response.body?.cancel();
  return response;
};
export async function audit(input, fetcher = fetch) {
  const url = new URL(input);
  if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password) throw new Error('Use an HTTP(S) URL without credentials.');
  if (url.search || url.hash) throw new Error('Use a canonical site URL without query or fragment.');
  const base = new URL(url.href);
  if (!base.pathname.endsWith('/')) base.pathname += '/';
  const home = await request(base, fetcher);
  const checks = [
    { name: 'HTTPS URL', status: url.protocol === 'https:' ? 'pass' : 'review' },
    ...['strict-transport-security','content-security-policy','x-content-type-options','referrer-policy'].map(name => ({
      name, status: home.headers.has(name) ? 'pass' : 'review', detail: home.headers.get(name) ?? 'Not present on this response'
    }))
  ];
  for (const path of ['wp-json/', 'xmlrpc.php']) {
    try {
      const response = await request(new URL(path, base), fetcher);
      checks.push({name: path, status: 'info', detail: 'HTTP ' + response.status});
    } catch (error) { checks.push({name: path, status:'unknown', detail: String(error.message)}); }
  }
  return {url: base.href, homepageStatus: home.status, checks, note: 'Observations only. Missing headers and reachable endpoints are not proof of vulnerabilities.'};
}
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const target = process.argv[2];
  if (!target) { console.error('Usage: node audit.mjs https://your-wordpress-site.example/'); process.exitCode = 2; }
  else try { console.log(JSON.stringify(await audit(target), null, 2)); }
  catch (error) { console.error(error.message); process.exitCode = 1; }
}
