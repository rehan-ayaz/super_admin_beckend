import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { mkdirSync, readFileSync, readdirSync, statSync } from 'node:fs';
import { resolve, join } from 'node:path';
import { execFileSync } from 'node:child_process';
import { Registry, now } from '../src/database/connection.js';
import { hashPassword } from '../src/security/crypto.js';
import { buildApp } from '../src/app.js';
const origin='http://127.0.0.1:3002', masterRoot=process.env.CF_MASTER_ROOT||'D:/Addiztech/contentflow';
const tag=randomUUID().slice(0,8);
const dir=resolve('../.local/master-verification');mkdirSync(dir,{recursive:true});
const retry=process.argv.includes('--retry-latest'); const previous=readdirSync(dir).filter(n=>n.endsWith('.sqlite')).sort((a,b)=>statSync(join(dir,b)).mtimeMs-statSync(join(dir,a)).mtimeMs)[0];const r=new Registry(join(dir,retry&&previous?previous:tag+'.sqlite'));r.migrate();
const actor=randomUUID(),password=randomUUID()+randomUUID();
r.run("INSERT INTO accounts VALUES(?,?,?,'super_admin','active',?)",actor,'tester-'+tag+'@example.test',await hashPassword(password),now());
const app=await buildApp(r,{path:':memory:',origin,secure:false,port:4002,host:'127.0.0.1',sessionMinutes:60,masterRoot,demoPgConfig:undefined,pgAdminPath:undefined});
let siteId:string|undefined;
try{
 const req=await app.inject({method:'POST',url:'/api/auth/login',headers:{origin},payload:{email:'tester-'+tag+'@example.test',password}});
 assert.equal(req.statusCode,200);const headers={origin,cookie:String(req.headers['set-cookie']).split(';')[0]!,'x-csrf-token':req.json().csrf,'idempotency-key':randomUUID()};
 const data={name:'Workflow Test '+tag,slug:'test-'+tag,ownerEmail:'owner-'+tag+'@example.test',demo:false};
 let id:string;let expectedEmail:string;
 if(retry){const old=r.one("SELECT j.id,j.website_id,a.email FROM provisioning_jobs j JOIN websites w ON w.id=j.website_id JOIN accounts a ON a.id=w.owner_id WHERE j.status='failed' LIMIT 1");assert.ok(old,'No failed test job');id=String(old.website_id);expectedEmail=String(old.email);const result=await app.inject({method:'POST',url:'/api/jobs/'+old.id+'/retry',headers});assert.equal(result.statusCode,200);console.log('Retrying failed isolated fixture');}else{assert.equal((await app.inject({method:'POST',url:'/api/websites',headers:{origin,'idempotency-key':randomUUID()},payload:data})).statusCode,401);const post=()=>app.inject({method:'POST',url:'/api/websites',headers,payload:data});const out=await post();assert.equal(out.statusCode,201);id=String(out.json().id);expectedEmail=data.ownerEmail;assert.equal((await post()).statusCode,200);assert.equal(r.all('SELECT * FROM websites').length,1);}
 siteId=String(r.one('SELECT site_id FROM managed_sites WHERE website_id=?',id)?.site_id);
 let final;
 for(let i=0;i<1800;i++){const d=(await app.inject({url:'/api/websites/'+id,headers})).json();if(i%15===0)console.log('Job step',d.job.step,d.job.status, d.steps.filter((s:{status:string})=>s.status==='completed').length+'/11');if(['completed','failed'].includes(d.job.status)){final=d;break;}await new Promise(resolve=>setTimeout(resolve,1000));}
 assert.ok(final,'Job timed out');console.log('Terminal state',final.job.status,final.job.error_code??'none');assert.equal(final.job.status,'completed');assert.equal(final.steps.filter((s:{status:string})=>s.status==='completed').length,11);assert.equal(final.website.status,'active');assert.equal(final.database.status,'ready');assert.ok(final.managed.preview_url);
 const c=await app.inject({method:'POST',url:'/api/websites/'+id+'/owner-credential',headers});assert.equal(c.statusCode,200);assert.equal(c.json().email,expectedEmail);assert.ok(c.json().password.length>=32);assert.equal((await app.inject({method:'POST',url:'/api/websites/'+id+'/owner-credential',headers})).statusCode,409);
 console.log('PASS real full CMS provisioning, progress, idempotency, authorization and one-time owner credential.');
}finally{await app.close();r.close();if(siteId&&/^s[a-f0-9]{24}$/.test(siteId)){const target=resolve('../.local/provisioned-sites',siteId);try{readFileSync(join(target,'manifest.json'));execFileSync(process.execPath,[resolve('../master-adapter/local.mjs'),'stop',siteId],{cwd:resolve('..'),env:{...process.env,CF_MASTER_ROOT:join(target,'template'),CF_MASTER_MANIFEST:join(target,'manifest.json')},stdio:'ignore',windowsHide:true,timeout:45000});}catch{console.log('Test runtime stop incomplete; inspect private fixture locally.');}}}
