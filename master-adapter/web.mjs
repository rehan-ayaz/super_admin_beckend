import { createServer } from 'node:http';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { join } from 'node:path';
import { siteById, authorize, environment, domainName, directory } from './registry.mjs';
import { installManagedWebSeo, rejectManagedWebResponse, serveKnownPolicyDocument } from './seo-headers.mjs';

const site = siteById(process.env.CONTENTFLOW_MASTER_SITE);
const dir = join(site.dir,'web');
if (process.cwd() !== dir || Object.entries(environment(site,'web')).some(([k,v]) => process.env[k] !== v)) {
  throw Error('Invalid web worker environment');
}
const health = await fetch('http://127.0.0.1:'+site.api+'/api/health');
if (!health.ok || (await health.json()).status !== 'ok') throw Error('API unavailable');
const aliases = JSON.parse(readFileSync(join(site.dir,'domains.json'),'utf8')).map(domainName);
if (aliases.some(host=>readFileSync(join(directory,'claims',host),'utf8') !== site.id)) throw Error('Invalid domain claim');
const { hostname, port } = new URL(site.origin);
const next = createRequire(join(dir,'package.json'))('next');
const app = next({dev:false,dir,hostname,port:Number(port)});
await app.prepare();
const handle = app.getRequestHandler();
const serve = async (req,res) => {
  const status = authorize(req,site,aliases);
  if (status !== 200) {
    rejectManagedWebResponse(res);
    if (status === 308) res.setHeader('Location',site.origin+req.url);
    res.writeHead(status).end();
    return;
  }
  installManagedWebSeo(req,res);
  try {
    if (await serveKnownPolicyDocument(req,res,site)) return;
    await handle(req,res);
  } catch {
    if (!res.headersSent) res.writeHead(500);
    res.end();
  }
};
for (const host of hostname === '127.0.0.1' ? ['127.0.0.1'] : ['127.0.0.1','::1']) {
  const server = createServer(serve);
  server.on('upgrade',(_,socket) => socket.destroy());
  server.listen(Number(port),host,() => console.log('Ready',site.origin,host));
}
