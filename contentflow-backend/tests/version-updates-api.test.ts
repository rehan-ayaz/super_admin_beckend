import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,mkdirSync,writeFileSync,readFileSync,cpSync,existsSync,rmSync} from 'node:fs';
import {join,dirname,resolve,sep} from 'node:path';
import {tmpdir} from 'node:os';
import {execFileSync} from 'node:child_process';
import {randomUUID} from 'node:crypto';
import {stageRelease,codeOnlyCompatibility,templateHash} from '../src/modules/updates/staging.js';
import {Registry,now} from '../src/database/connection.js';
import {hashPassword} from '../src/security/crypto.js';
import {buildApp} from '../src/app.js';
import {createWebsite,createSchema} from '../src/modules/websites/website.service.js';
import type {GitHubConnection,GitHubRelease} from '../src/modules/updates/github.js';

function file(root:string,path:string,text:string){const full=join(root,path);mkdirSync(dirname(full),{recursive:true});writeFileSync(full,text)}
function git(root:string,...args:string[]){return execFileSync('git',['-C',root,...args],{encoding:'utf8',windowsHide:true,stdio:['ignore','pipe','pipe']}).trim()}
function commit(root:string,label:string){git(root,'add','--all');git(root,'commit','-m',label);return git(root,'rev-parse','HEAD')}
function sourceFixture(){
 const root=mkdtempSync(join(tmpdir(),'cf-git-update-fixture-')),master=join(root,'master'),backend=join(master,'blog-cms-backend'),frontend=join(master,'blog-cms-frontend');
 for(const path of [backend,frontend]){mkdirSync(path,{recursive:true});git(path,'init');git(path,'config','user.email','fixture@example.test');git(path,'config','user.name','Fixture');}
 for(const name of ['package.json','package-lock.json','tsconfig.json'])file(backend,name,'{}');
 file(backend,'src/index.ts','export const value = "old";');
 for(const name of ['package.json','package-lock.json','tsconfig.json','next.config.ts','next-env.d.ts','middleware.ts','eslint.config.mjs','backend/package.json','backend/tsconfig.json'])file(frontend,name,'{}');
 for(const name of ['app/page.tsx','lib/data.ts','components/widget.tsx','backend/src/index.ts'])file(frontend,name,'export const value = "old";');
 file(frontend,'public/brand.svg','<svg/>');
 const original={tag:'v1.0.0',backendCommit:commit(backend,'fixture v1'),frontendCommit:commit(frontend,'fixture v1'),approved:true};
 file(backend,'src/index.ts','export const value = "new";');file(frontend,'app/page.tsx','export const value = "new";');
 const target={tag:'v1.1.0',name:'Verified fixture release',backendCommit:commit(backend,'fixture v2'),frontendCommit:commit(frontend,'fixture v2'),approved:true,publishedAt:'2026-12-29T00:00:00Z',notes:{backend:'Fixture backend',frontend:'Fixture frontend'}};
 file(backend,'src/index.ts','export const value = "dirty uncommitted";'); // staging must ignore this
 const cleanup=()=>{const p=resolve(root),parent=resolve(tmpdir());assert.ok(p.startsWith(parent+sep)&&p!==parent);rmSync(p,{recursive:true,force:true});};
 return {root,master,backend,frontend,original,target,cleanup};
}
function connection(releases:GitHubRelease[]):GitHubConnection{
 return {status:'ready',authMode:'anonymous',repositories:[{kind:'backend',status:'ready',defaultBranch:'main',branches:[],tags:[],releases:[]},{kind:'frontend',status:'ready',defaultBranch:'main',branches:[],tags:[],releases:[]}],releases};
}
test('exact Git tree staging ignores working-tree edits, verifies Git blobs and blocks dependency changes/unapproved release',async()=>{
 const f=sourceFixture();try{
  const a=await stageRelease(f.master,join(f.root,'staged'),f.original),b=await stageRelease(f.master,join(f.root,'staged'),f.target);
  assert.ok(readFileSync(join(a.directory,'blog-cms-backend/src/index.ts'),'utf8').includes('old'));
  assert.ok(readFileSync(join(b.directory,'blog-cms-backend/src/index.ts'),'utf8').includes('new'));
  assert.ok(readFileSync(join(f.backend,'src/index.ts'),'utf8').includes('dirty uncommitted'));
  assert.notEqual(a.checksum,b.checksum);assert.equal(templateHash(b.directory),b.checksum);
  const plan=codeOnlyCompatibility(a.directory,b.directory,a.checksum);assert.equal(plan.compatible,true);assert.equal(plan.changedFiles,2);
  await assert.rejects(stageRelease(f.master,join(f.root,'staged'),{...f.target,approved:false}));
  file(b.directory,'blog-cms-backend/package-lock.json','{"changed":true}');assert.equal(codeOnlyCompatibility(a.directory,b.directory,a.checksum).compatible,false);
  assert.equal(codeOnlyCompatibility(a.directory,b.directory,'0'.repeat(64)).compatible,false);
 }finally{f.cleanup()}
});
test('catalog, exact preview, role/CSRF protections, fail-closed deployment history and moved tag',async()=>{
 const f=sourceFixture();const path=join(f.root,'registry.sqlite');const r=new Registry(path);r.migrate();
 const admin=randomUUID(),viewer=randomUUID(),password='fixture-long-password-29!',hash=await hashPassword(password),origin='http://127.0.0.1:3002';
 r.run("INSERT INTO accounts VALUES(?,?,?,'super_admin','active',?)",admin,'admin@example.test',hash,now());
 r.run("INSERT INTO accounts VALUES(?,?,?,'viewer','active',?)",viewer,'viewer@example.test',hash,now());
 const site=createWebsite(r,admin,randomUUID(),createSchema.parse({name:'Fixture site',slug:'fixture-site',ownerEmail:'owner@example.test',demo:false}));
 const siteId='s'+site.id.replaceAll('-','').slice(0,24),base=await stageRelease(f.master,join(f.root,'staged-base'),f.original),targetPath=join(f.root,'provisioned-sites',siteId,'template');
 mkdirSync(dirname(targetPath),{recursive:true});cpSync(base.directory,targetPath,{recursive:true});
 r.run("UPDATE websites SET status='active' WHERE id=?",site.id);r.run("UPDATE provisioning_jobs SET status='completed' WHERE website_id=?",site.id);
 r.run('INSERT INTO managed_sites(website_id,site_id,template_version,created_at) VALUES(?,?,?,?)',site.id,siteId,base.checksum,now());
 let feed=connection([f.target]);
 // Master provisioning is deliberately disabled in the fixture. Update routes are
 // mounted with masterRoot but no actual managed backend or site runner.
 const app=await buildApp(r,{path,origin,secure:false,port:4002,host:'127.0.0.1',sessionMinutes:60},{masterRootOverride:f.master,read:async()=>feed,approvedTags:[f.target.tag]});
 try{
  assert.equal((await app.inject('/api/updates')).statusCode,401);
  const headers=async(email:string)=>{const x=await app.inject({method:'POST',url:'/api/auth/login',headers:{origin},payload:{email,password}});assert.equal(x.statusCode,200);return {origin,cookie:String(x.headers['set-cookie']).split(';')[0]!,'x-csrf-token':x.json().csrf}};
  const a=await headers('admin@example.test'),v=await headers('viewer@example.test');
  assert.equal((await app.inject({url:'/api/updates',headers:v})).statusCode,200);
  for(const endpoint of ['check','preview','deploy'])assert.equal((await app.inject({method:'POST',url:'/api/updates/'+endpoint,headers:v,payload:{}})).statusCode,403);
  assert.equal((await app.inject({method:'POST',url:'/api/updates/check',headers:{origin,cookie:a.cookie}})).statusCode,403);
  const checked=await app.inject({method:'POST',url:'/api/updates/check',headers:a});assert.equal(checked.statusCode,200);assert.equal(checked.json().latestApproved,f.target.tag);
  assert.equal(checked.json().currentMaster,null); // dirty master is not falsely marked installed
  const plan=await app.inject({method:'POST',url:'/api/updates/preview',headers:a,payload:{websiteIds:[site.id],tag:f.target.tag}});
  assert.equal(plan.statusCode,200);assert.equal(plan.json().eligible,false);assert.equal(plan.json().sites[0].changedFiles,2);
  assert.ok(plan.json().sites[0].reasons.some((x:string)=>x.includes('runtime adapter')));
  const deploy=await app.inject({method:'POST',url:'/api/updates/deploy',headers:a,payload:{websiteIds:[site.id],tag:f.target.tag,confirmation:'DEPLOY'}});
  assert.equal(deploy.statusCode,409);assert.equal(deploy.json().status,'blocked');assert.equal(templateHash(targetPath),base.checksum);
  const history=(await app.inject({url:'/api/updates',headers:a})).json().deployments;assert.equal(history[0].status,'blocked');assert.equal(history[0].verification_status,'not_run');assert.equal(history[0].backup_ref,null);
  const rollback=await app.inject({method:'POST',url:'/api/updates/deployments/'+history[0].id+'/rollback',headers:a});assert.equal(rollback.statusCode,409);
  assert.equal(r.one('SELECT installed_release_tag FROM managed_sites')!.installed_release_tag,null);
  feed=connection([{...f.target,backendCommit:f.original.backendCommit}]);
  const moved=await app.inject({method:'POST',url:'/api/updates/check',headers:a});assert.equal(moved.statusCode,200);assert.equal(moved.json().latestApproved,null);
  assert.equal(moved.json().releases[0].availability,'conflict');assert.equal(moved.json().releases[0].backendCommit,f.target.backendCommit);
  assert.equal(templateHash(targetPath),base.checksum);
 }finally{await app.close();r.close();f.cleanup()}
});