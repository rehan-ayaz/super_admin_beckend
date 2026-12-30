import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { spawnSync } from 'node:child_process';
import { mkdirSync, readFileSync, writeFileSync, readdirSync, statSync } from 'node:fs';
import { resolve, join } from 'node:path';
import { createServer } from 'node:net';
import pg from 'pg';
type Site={id:string;origin:string;api:number;pg:number;redis:number;name:string;email:string;demo:boolean;color:string;topic:string;title:string};
const root=resolve('..'), runtime=join(root,'.local','provisioned-sites'), fixtureDir=join(root,'.local','master-verification');
const latest=readdirSync(fixtureDir).filter(n=>n.endsWith('.sqlite')).sort((a,b)=>statSync(join(fixtureDir,b)).mtimeMs-statSync(join(fixtureDir,a)).mtimeMs)[0];
assert.ok(latest);const registry=new DatabaseSync(join(fixtureDir,latest),{readOnly:true});
const row=registry.prepare("SELECT m.site_id FROM managed_sites m JOIN websites w ON w.id=m.website_id WHERE w.status='active'").get();registry.close();
const firstId=String(row?.site_id);assert.match(firstId,/^s[a-f0-9]{24}$/);
const first=JSON.parse(readFileSync(join(runtime,firstId,'manifest.json'),'utf8')) as Site;assert.match(first.email,/@example\.test$/);
const source=join(runtime,first.id,'template');
async function free(port:number){return new Promise<boolean>(ok=>{const s=createServer();s.on('error',()=>ok(false));s.listen(port,'127.0.0.1',()=>s.close(()=>ok(true)));});}
let base=24000;while(base<25000&&!(await Promise.all([base,base+1,base+2,base+3].map(free))).every(Boolean))base+=4;assert.ok(base<25000);
const secondId='s'+randomUUID().replaceAll('-','').slice(0,24);
const second:Site={id:secondId,origin:'http://'+secondId+'.localhost:'+base,api:base+1,pg:base+2,redis:base+3,name:'Isolation Peer',email:'peer@example.test',demo:true,color:'#6237ab',topic:'Science',title:'Peer article'};
mkdirSync(join(runtime,second.id),{recursive:true});writeFileSync(join(runtime,second.id,'manifest.json'),JSON.stringify(second),{flag:'wx',mode:0o600});
const run=(site:Site,action:string)=>{const r=spawnSync(process.execPath,[join(root,'master-adapter','local.mjs'),action,site.id],{cwd:root,env:{...process.env,CF_MASTER_ROOT:source,CF_MASTER_MANIFEST:join(runtime,site.id,'manifest.json')},stdio:'ignore',windowsHide:true,timeout:120000});assert.equal(r.status,0,'Isolated adapter stage failed: '+action);};
const credentials=(site:Site)=>JSON.parse(readFileSync(join(runtime,site.id,'credentials.json'),'utf8')) as Record<string,string>;
const call=(site:Site,path:string,body?:unknown,cookie?:string)=>fetch('http://127.0.0.1:'+site.api+path,{headers:{origin:site.origin,...(cookie?{cookie}:{}),...(body?{'content-type':'application/json'}:{})},...(body?{method:'POST',body:JSON.stringify(body)}:{}),signal:AbortSignal.timeout(10000)});
async function health(site:Site){for(let i=0;i<60;i++){try{const r=await call(site,'/api/health');if(r.ok){const x=await r.json();if(x.db&&x.redis)return;}}catch{}await new Promise(r=>setTimeout(r,1000));}throw Error('Isolated API not ready');}
async function login(site:Site){const r=await call(site,'/api/auth/login',{email:site.email,password:credentials(site).password});assert.equal(r.status,200);return r.headers.getSetCookie().map(s=>s.split(';')[0]).join('; ');}
async function denyDb(from:Site,to:Site){const c=new pg.Client({host:'127.0.0.1',port:to.pg,database:'cf_'+to.id,user:from.id,password:credentials(from).postgres,connectionTimeoutMillis:5000});try{await assert.rejects(c.connect(),(e:{code?:string})=>e.code==='28P01'||e.code==='28000');}finally{await c.end().catch(()=>{})}}
try{
 run(first,'database');run(first,'api');await health(first);
 run(second,'database');run(second,'schema');run(second,'api');await health(second);
 const a=await login(first),b=await login(second);
 try{
  const sa=await (await call(first,'/api/settings/public')).json(),sb=await (await call(second,'/api/settings/public')).json();
  assert.equal(sa.settings.site_title,first.name);assert.equal(sb.settings.site_title,second.name);assert.notEqual(sa.settings.site_title,sb.settings.site_title);
  assert.equal((await call(first,'/api/auth/me',undefined,a)).status,200);
  assert.equal((await call(second,'/api/auth/me',undefined,b)).status,200);
  assert.equal((await call(first,'/api/auth/me',undefined,b)).status,401);
  assert.equal((await call(second,'/api/auth/me',undefined,a)).status,401);
  assert.equal((await call(first,'/api/posts/'+second.id+'-notes')).status,404);
  await denyDb(first,second);await denyDb(second,first);
  console.log('PASS two isolated full CMS databases, roles, content, settings and session credentials.');
 }finally{await call(first,'/api/auth/logout',{},a);await call(second,'/api/auth/logout',{},b);}
 run(first,'restore');console.log('PASS isolated PostgreSQL dump and restore digest verification.');
}finally{for(const s of [second,first]){try{run(s,'stop');}catch{console.log('Synthetic fixture stop needs local review.');}}}
