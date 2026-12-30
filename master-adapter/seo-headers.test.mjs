import assert from 'node:assert/strict';
import test from 'node:test';
import {createServer} from 'node:http';
import {createRequire} from 'node:module';
import {managedResponsePolicy,filterManagedPublicPayload,installManagedWebSeo,registerManagedApiSeo,rejectManagedWebResponse,knownPolicyDocument,serveKnownPolicyDocument} from './seo-headers.mjs';
const Fastify=createRequire(new URL('../contentflow-backend/package.json',import.meta.url))('fastify');
const id='aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee';

test('managed API pinned wrapper applies noindex even on denied/error/API, preserves public images and filters settings/profiles',async()=>{
 const app=Fastify();
 // Mirror actual adapter: wrapped Fastify app has already registered its snapshot routes.
 await app.register(async child=>{
  child.get('/api/admin/settings',async(_q,r)=>r.code(401).send({error:'Denied'}));
  child.get('/api/settings/public',async()=>({settings:{site_title:'Fixture A',seo_robots_index:false,logo_url:'/brand.svg',design_system:{theme:'fixture'},code_manager_settings:{private:'do not expose'},internal_service:{private:'do not expose'}}}));
  child.get('/api/authors/:id',async q=>({author:{id:q.params.id}}));
  child.get('/api/media/files/:id',async(q,r)=>r.header('Cache-Control','public, max-age=0').header('Content-Disposition',q.query.download?'attachment':'inline').type('image/png').send(Buffer.from('synthetic image')));
  child.get('/api/public/sitemap-data',async()=>({allowIndex:true,homepage:true,blog:true,posts:[{slug:'story'},{slug:'preview'}],pages:[{slug:'about'},{slug:'admin'},{slug:'cf-panel'},{slug:'../auth'}],categories:[],tags:[],authors:[{id:1}]}));
 });
 const pool={query:async(sql,params)=>{assert.match(sql,/p.status='published'/);return {rows:params[0]==='23'?[{ok:1}]:[]}}};
 registerManagedApiSeo(app,pool);
 try{
  const denied=await app.inject('/api/admin/settings');assert.equal(denied.statusCode,401);assert.equal(denied.headers['x-robots-tag'],'noindex, nofollow');assert.match(denied.headers['cache-control'],/private.*no-store/);
  const publicSettings=await app.inject('/api/settings/public');assert.equal(publicSettings.headers['x-robots-tag'],'noindex, nofollow');
  assert.deepEqual(publicSettings.json(),{settings:{site_title:'Fixture A',logo_url:'/brand.svg',seo_robots_index:false,design_system:{theme:'fixture'}}});
  assert.equal((await app.inject('/api/authors/17')).statusCode,404);assert.equal((await app.inject('/api/authors/23')).statusCode,200);
  const image=await app.inject('/api/media/files/'+id);assert.equal(image.headers['x-robots-tag'],undefined);
  const download=await app.inject('/api/media/files/'+id+'?download=1');assert.equal(download.headers['x-robots-tag'],'noindex, nofollow');
  const missing=await app.inject('/api/missing');assert.equal(missing.headers['x-robots-tag'],'noindex, nofollow');
  const data=(await app.inject('/api/public/sitemap-data')).json();assert.deepEqual(data.posts.map(r=>r.slug),['story']);assert.deepEqual(data.pages.map(r=>r.slug),['about']);
 }finally{await app.close();}
});

test('managed web header enforcement covers final Next response headers, private redirects, alias errors and public HTML/media',async()=>{
 const server=createServer((req,res)=>{
  if(req.url==='/bad-host'){rejectManagedWebResponse(res);res.writeHead(421).end();return;}
  installManagedWebSeo(req,res);
  if(req.url==='/admin/login'){res.writeHead(200,{'Content-Type':'text/html','X-Robots-Tag':'index, follow','Cache-Control':'public, max-age=60'}).end('fixture');return;}
  if(req.url==='/cf-panel'){res.writeHead(307,['Location','/admin/login','X-Robots-Tag','index, follow']).end();return;}
  if(req.url==='/blog/preview'){res.setHeader('Content-Type','text/html');res.end('draft fixture');return;}
  if(req.url==='/uploads/forms/fixture'){res.writeHead(404).end();return;}
  if(req.url==='/api/media/files/'+id){res.writeHead(200,{'Content-Type':'image/png','Cache-Control':'public, max-age=0','Content-Disposition':'inline'}).end('image fixture');return;}
  if(req.url==='/api/settings/public'){res.setHeader('Content-Type','application/json');res.end('{}');return;}
  if(req.url==='/missing'){res.writeHead(404).end();return;}
  if(req.url==='/about'){res.setHeader('X-Robots-Tag','index, follow');res.end('public');return;}
  res.end('public');
 });
 await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));const origin='http://127.0.0.1:'+server.address().port;
 try{
  for(const path of ['/admin/login','/cf-panel','/blog/preview','/uploads/forms/fixture','/bad-host']){
   const res=await fetch(origin+path,{redirect:'manual'});assert.equal(res.headers.get('x-robots-tag'),'noindex, nofollow',path);
   assert.match(res.headers.get('cache-control'),/private.*no-store/,path);
  }
  for(const path of ['/api/settings/public','/missing'])assert.equal((await fetch(origin+path)).headers.get('x-robots-tag'),'noindex, nofollow');
  assert.equal((await fetch(origin+'/about')).headers.get('x-robots-tag'),'index, follow');
  assert.equal((await fetch(origin+'/api/media/files/'+id)).headers.get('x-robots-tag'),null);
 }finally{await new Promise(resolve=>server.close(resolve));}
});

test('strict scoped policy preserves only actual public media and trusted image CDN redirect, not other API or private bytes',()=>{
 const image={url:'/api/media/files/'+id,method:'GET',status:200,contentType:'image/png',cacheControl:'public, max-age=0',disposition:'inline'};
 assert.equal(managedResponsePolicy(image).noIndex,false);
 for(const change of [{status:404},{contentType:'application/pdf'},{cacheControl:'private, no-store'},{disposition:'attachment'},{url:image.url+'?download=1'},{url:'/api/admin/media/'+id},{url:'/api/avatars/comment/1'},{url:'/api/media/files/not-a-uuid'},{method:'POST'}]){
  assert.equal(managedResponsePolicy({...image,...change}).noIndex,true);
 }
 const redirect={...image,status:302,contentType:'',location:'https://res.cloudinary.com/demo/image/upload/v123/folder/sample.png'};
 assert.equal(managedResponsePolicy(redirect).noIndex,false);assert.equal(managedResponsePolicy({...redirect,location:'https://evil.example/example.png'}).noIndex,true);
 assert.equal(managedResponsePolicy({url:'/ad%6din/login',method:'GET',status:200}).noIndex,true);
 assert.equal(managedResponsePolicy({url:'/%61pi/settings/public',method:'GET',status:200}).noIndex,true);
 assert.equal(managedResponsePolicy({url:'/administrator-news',method:'GET',status:200}).noIndex,false);
});

test('known robots/sitemap overlay leaves admin crawlable and keeps enabled custom rules delegated per site',async()=>{
 const privateSite={origin:'http://site-a.localhost:18000',api:18001},publicSite={origin:'http://site-b.localhost:18004',api:18005};
 const noindex=knownPolicyDocument('/robots.txt',{allowIndex:false,content:'User-agent: *\nDisallow: /admin'},privateSite.origin);
 assert.match(noindex.body,/Allow: \//);assert.doesNotMatch(noindex.body,/Disallow: \/admin|Sitemap:/);
 const empty=knownPolicyDocument('/sitemap-index.xml',{allowIndex:false,content:''},privateSite.origin);assert.match(empty.body,/<sitemapindex .*><\/sitemapindex>/);assert.doesNotMatch(empty.body,/<loc>/);
 const enabled=knownPolicyDocument('/robots.txt',{allowIndex:true,content:''},publicSite.origin);assert.match(enabled.body,/site-b\.localhost:18004\/sitemap\.xml/);assert.doesNotMatch(enabled.body,/site-a/);
 assert.equal(knownPolicyDocument('/sitemap-index.xml',{allowIndex:true,content:''},publicSite.origin),null);
 assert.equal(knownPolicyDocument('/robots.txt',{allowIndex:true,content:'User-agent: *\nDisallow: /custom-public'},publicSite.origin),null);
 const captured={headers:{},status:null,body:null,setHeader(k,v){this.headers[k]=v;},writeHead(s){this.status=s;return this;},end(v){this.body=v;}};
 const mock=async url=>{assert.equal(url,'http://127.0.0.1:18001/api/public/robots');return new Response(JSON.stringify({allowIndex:false,content:''}));};
 assert.equal(await serveKnownPolicyDocument({method:'GET',url:'/sitemap-index.xml'},captured,privateSite,mock),true);assert.equal(captured.status,200);assert.doesNotMatch(captured.body,/<loc>/);
 assert.equal(await serveKnownPolicyDocument({method:'GET',url:'/robots.txt'},captured,privateSite,async()=>{throw Error('unavailable');}),false);
 assert.equal(filterManagedPublicPayload('/api/public/sitemap-data',{allowIndex:false,posts:[{slug:'must-not-index'}]}).posts.length,0);
});
