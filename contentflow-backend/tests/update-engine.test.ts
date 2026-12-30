import {test} from 'node:test';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {createHash,randomUUID} from 'node:crypto';
import {copyFileSync,cpSync,existsSync,linkSync,mkdirSync,mkdtempSync,readFileSync,realpathSync,rmSync,writeFileSync} from 'node:fs';
import {dirname,join,resolve,sep} from 'node:path';
import {tmpdir} from 'node:os';
import {spawnSync} from 'node:child_process';
import {hashReleaseTree,recoverControlledUpdate,runControlledUpdate,type ApprovedCodeUpdate,type Baseline,type CommitPair,type EngineOptions,type UpdateLease,type UpdateRuntime} from '../src/modules/updates/engine.js';

const baseCommits:CommitPair={backend:'a'.repeat(40),frontend:'b'.repeat(40)};
const newCommits:CommitPair={backend:'c'.repeat(40),frontend:'d'.repeat(40)};
type Faults={backupInvalid?:boolean;failBuild?:boolean;failHealth?:boolean;failRestoreOnce?:boolean;abort?:AbortController;mutateProtected?:boolean;tamperBackup?:boolean};
function deleteDisposable(path:string){
 const real=realpathSync(path),base=realpathSync(tmpdir());
 assert.ok(real.startsWith(base+sep+'cf-update-engine-')&&dirname(real)===base,'Refuse non-fixture cleanup');
 rmSync(real,{recursive:true,force:true});
}
function code(version:string,broken=false){
 return [
  "const {DatabaseSync}=require('node:sqlite');",
  "const {readFileSync}=require('node:fs');",
  "const db=new DatabaseSync(process.argv[2],{readOnly:true});",
  "const row=db.prepare('SELECT site,owner,content FROM site_data').get();",
  "const cfg=JSON.parse(readFileSync(process.argv[3],'utf8'));",
  "const media=readFileSync(process.argv[4],'utf8');",
  'db.close();',
  broken?'process.exit(17);':"if(row.site!==cfg.site||media!==row.content||!row.owner)process.exit(9);",
  "console.log(JSON.stringify({healthy:true,version:"+JSON.stringify(version)+",site:row.site}));",
 ].join('\n');
}
function makeCode(root:string,version:string,broken=false,lock='v1'){
 mkdirSync(join(root,'src'),{recursive:true});
 writeFileSync(join(root,'src','app.cjs'),code(version,broken));
 writeFileSync(join(root,'package-lock.json'),JSON.stringify({fixture:lock}));
}
function protectedDigest(root:string){
 const db=new DatabaseSync(join(root,'site.sqlite'),{readOnly:true});let rows;
 try{assert.equal(db.prepare('PRAGMA integrity_check').get()!.integrity_check,'ok');rows=db.prepare('SELECT * FROM site_data').all();}finally{db.close();}
 const h=createHash('sha256');h.update(JSON.stringify(rows));h.update(readFileSync(join(root,'site-config.json')));h.update(readFileSync(join(root,'media.txt')));return h.digest('hex');
}
function fixture(){
 const root=mkdtempSync(join(tmpdir(),'cf-update-engine-')),options:EngineOptions={disposableRoot:root,workRoot:join(root,'work')};
 function createSite(id:string){
  const siteRoot=join(root,'sites',id),codeRoot=join(siteRoot,'code');makeCode(codeRoot,'v1');
  const db=new DatabaseSync(join(siteRoot,'site.sqlite'));try{
   db.exec('CREATE TABLE site_data(site TEXT PRIMARY KEY,owner TEXT NOT NULL,content TEXT NOT NULL);');
   db.prepare('INSERT INTO site_data VALUES(?,?,?)').run(id,'synthetic-owner-'+id,'synthetic-content-'+id);
  }finally{db.close();}
  writeFileSync(join(siteRoot,'site-config.json'),JSON.stringify({site:id,setting:'site-specific'}));
  writeFileSync(join(siteRoot,'media.txt'),'synthetic-content-'+id);
  writeFileSync(join(siteRoot,'commits.json'),JSON.stringify(baseCommits));
  const stats={backups:0,builds:0,activations:0,restores:0,healthChecks:0};
  return {id,siteRoot,codeRoot,stats};
 }
 const a=createSite('site-a'),b=createSite('site-b'),leased=new Set<string>(),sites=new Map([[a.id,a],[b.id,b]]);
 function runtime(faults:Faults={}):UpdateRuntime{
  return {kind:'disposable-fixture',async acquire(siteId):Promise<UpdateLease>{
   if(leased.has(siteId))throw new Error('fixture lease already held');const site=sites.get(siteId);assert.ok(site);
   leased.add(siteId);
   const {siteRoot,codeRoot,stats}=site;let backupPath:string|undefined;
   const readCommits=():CommitPair=>JSON.parse(readFileSync(join(siteRoot,'commits.json'),'utf8'));
   const snapshotNames=['site.sqlite','site-config.json','media.txt','commits.json'];
   const copyState=(from:string,to:string)=>{
    mkdirSync(to,{recursive:true});cpSync(join(from,'code'),join(to,'code'),{recursive:true});
    for(const name of snapshotNames)copyFileSync(join(from,name),join(to,name));
   };
   return {
    siteId,siteRoot,isolated:true,writesQuiesced:true,
    async inspect(){return {siteId,codeRoot,commits:readCommits(),protectedStateDigest:protectedDigest(siteRoot)};},
    async health(){
     stats.healthChecks++;
     const check=spawnSync(process.execPath,[join(codeRoot,'src','app.cjs'),join(siteRoot,'site.sqlite'),join(siteRoot,'site-config.json'),join(siteRoot,'media.txt')],{encoding:'utf8',timeout:5000,windowsHide:true});
     if(check.status!==0)return false;
     const response=JSON.parse(check.stdout.trim()) as {healthy:boolean;version:string;site:string};
     return response.healthy&&response.site===siteId&&response.version===(readCommits().backend===baseCommits.backend?'v1':'v2')&&!(faults.failHealth&&readCommits().backend===newCommits.backend);
    },
    async backup(target){stats.backups++;backupPath=target;copyState(siteRoot,target);},
    async verifyBackup(target,baseline){
     const restored=mkdtempSync(join(tmpdir(),'cf-update-engine-'));
     try{
      copyState(target,restored);
      const treeDigest=hashReleaseTree(join(restored,'code')),protectedStateDigest=protectedDigest(restored);
      const restoredCommits=JSON.parse(readFileSync(join(restored,'commits.json'),'utf8'));
      return {siteId,treeDigest,protectedStateDigest,verifiedRestore:!faults.backupInvalid&&JSON.stringify(restoredCommits)===JSON.stringify(baseline.commits)};
     }finally{deleteDisposable(restored);}
    },
    async build(candidate,output){
     stats.builds++;
     const source=join(candidate,'src','app.cjs');
     const built=spawnSync(process.execPath,['--check',source],{encoding:'utf8',timeout:5000,windowsHide:true});
     if(built.status!==0||faults.failBuild)throw new Error('fixture build failed');
     copyFileSync(source,join(output,'app.cjs'));
    },
    async activate(candidate,output,commits){
     stats.activations++;
     // Build output must actually correspond to the approved staged code.
     assert.deepEqual(readFileSync(join(output,'app.cjs')),readFileSync(join(candidate,'src','app.cjs')));
     copyFileSync(join(output,'app.cjs'),join(codeRoot,'src','app.cjs'));
     copyFileSync(join(candidate,'package-lock.json'),join(codeRoot,'package-lock.json'));
     writeFileSync(join(siteRoot,'commits.json'),JSON.stringify(commits));
     if(faults.mutateProtected)writeFileSync(join(siteRoot,'site-config.json'),JSON.stringify({site:siteId,setting:'unexpected-change'}));
     if(faults.tamperBackup&&backupPath)writeFileSync(join(backupPath,'media.txt'),'corrupted-fixture');
     faults.abort?.abort();
    },
    async restore(backup: string,baseline:Baseline){
     stats.restores++;
     if(faults.failRestoreOnce){faults.failRestoreOnce=false;throw new Error('fixture interrupted during restore');}
     copyState(backup,siteRoot);assert.equal(hashReleaseTree(codeRoot),baseline.treeDigest);
    },
    async release(){leased.delete(siteId);},
   };
  }};
 }
 function release(path:string,broken=false,lock='v1'){const releaseRoot=join(root,path);makeCode(releaseRoot,'v2',broken,lock);return releaseRoot;}
 function request(releaseRoot:string,site=a):ApprovedCodeUpdate{
  return {siteId:site.id,operationId:randomUUID(),approvalId:randomUUID(),expectedBaseTreeDigest:hashReleaseTree(site.codeRoot),release:{root:releaseRoot,commits:newCommits,treeDigest:hashReleaseTree(releaseRoot)}};
 }
 const state=(site=a)=>({code:hashReleaseTree(site.codeRoot),protected:protectedDigest(site.siteRoot),commits:readFileSync(join(site.siteRoot,'commits.json'),'utf8')});
 const journal=(request:ApprovedCodeUpdate)=>JSON.parse(readFileSync(join(options.workRoot,'jobs',request.siteId,request.operationId,'journal.json'),'utf8'));
 return {root,options,a,b,runtime,release,request,state,journal,close:()=>deleteDisposable(root)};
}

test('approved paired release builds real code, verifies running health and data, preserves isolated peer',async()=>{
 const f=fixture();try{
  const a=f.state(),b=f.state(f.b),release=f.release('approved'),request=f.request(release);
  const result=await runControlledUpdate(request,f.runtime(),f.options);
  assert.equal(result.status,'completed',JSON.stringify(result));assert.equal(result.changedFiles,1);
  assert.equal(f.state().code,hashReleaseTree(release));assert.notEqual(f.state().code,a.code);
  assert.equal(f.state().protected,a.protected);assert.deepEqual(JSON.parse(f.state().commits),newCommits);
  assert.deepEqual(f.state(f.b),b);assert.equal(f.b.stats.backups,0);assert.equal(f.b.stats.activations,0);
  assert.equal(f.a.stats.backups,1);assert.equal(f.a.stats.builds,1);assert.equal(f.a.stats.activations,1);assert.equal(f.a.stats.restores,0);
  assert.equal(f.journal(request).phase,'completed');assert.equal(existsSync(join(f.options.workRoot,'site-a_lock')),false);
 }finally{f.close();}
});

test('mutable artifact, stale baseline, invalid commit pair, changed lockfile and managed targets are blocked before activation',async()=>{
 const f=fixture();try{
  const baseline=f.state(),next=f.release('approved');
  const stale=f.request(next);stale.expectedBaseTreeDigest='0'.repeat(64);
  assert.equal((await runControlledUpdate(stale,f.runtime(),f.options)).reason,'BASELINE_MISMATCH');
  const invalid=f.request(next);invalid.release.commits={backend:'main',frontend:newCommits.frontend};
  assert.equal((await runControlledUpdate(invalid,f.runtime(),f.options)).reason,'INVALID_APPROVAL');
  const changedLock=f.request(f.release('lockfile-change',false,'v2'));
  assert.equal((await runControlledUpdate(changedLock,f.runtime(),f.options)).reason,'UNSAFE_NON_CODE_CHANGE');
  const tampered=f.request(next);writeFileSync(join(next,'src','app.cjs'),code('unapproved'));
  assert.equal((await runControlledUpdate(tampered,f.runtime(),f.options)).reason,'ARTIFACT_MISMATCH');
  const fakeManaged:UpdateRuntime={kind:'managed-site',async acquire(){throw new Error('must not invoke');}};
  assert.equal((await runControlledUpdate(f.request(next),fakeManaged,f.options)).reason,'MANAGED_ADAPTER_UNVALIDATED');
  assert.deepEqual(f.state(),baseline);assert.equal(f.a.stats.activations,0);assert.equal(f.a.stats.backups,0);
 }finally{f.close();}
});

test('unsafe hardlink and unverified backup are denied before build or activation',async()=>{
 const f=fixture();try{
  const baseline=f.state(),next=f.release('approved'),request=f.request(next);
  const original=join(next,'src','app.cjs'),external=join(f.root,'external.cjs');linkSync(original,external);
  assert.equal((await runControlledUpdate(request,f.runtime(),f.options)).reason,'UNSAFE_TREE_ENTRY');
  const backup=f.request(f.release('backup-test'));
  const result=await runControlledUpdate(backup,f.runtime({backupInvalid:true}),f.options);
  assert.equal(result.status,'blocked');assert.equal(result.reason,'BACKUP_RESTORE_UNVERIFIED');
  assert.deepEqual(f.state(),baseline);assert.equal(f.a.stats.activations,0);assert.equal(f.a.stats.builds,0);
 }finally{f.close();}
});

test('failed build, unhealthy activation, protected state change and interrupted activation restore only the selected site',async()=>{
 const f=fixture();try{
  const baseline=f.state(),peer=f.state(f.b),next=f.release('approved');
  const build=f.request(next),buildResult=await runControlledUpdate(build,f.runtime({failBuild:true}),f.options);
  assert.equal(buildResult.status,'rolled_back');assert.equal(buildResult.reason,'BUILD_FAILED');assert.equal(f.a.stats.activations,0);assert.deepEqual(f.state(),baseline);
  const health=f.request(f.release('bad-health',true)),healthResult=await runControlledUpdate(health,f.runtime(),f.options);
  assert.equal(healthResult.status,'rolled_back');assert.equal(healthResult.reason,'HEALTH_FAILED');assert.deepEqual(f.state(),baseline);
  const changed=f.request(next),changedResult=await runControlledUpdate(changed,f.runtime({mutateProtected:true}),f.options);
  assert.equal(changedResult.status,'rolled_back');assert.equal(changedResult.reason,'PROTECTED_DATA_CHANGED');assert.deepEqual(f.state(),baseline);
  const controller=new AbortController(),interrupted=f.request(next);
  const interruptedResult=await runControlledUpdate(interrupted,f.runtime({abort:controller}),{...f.options,signal:controller.signal});
  assert.equal(interruptedResult.status,'rolled_back');assert.equal(interruptedResult.reason,'INTERRUPTED');assert.deepEqual(f.state(),baseline);
  assert.equal(f.a.stats.restores,4);assert.deepEqual(f.state(f.b),peer);assert.equal(f.b.stats.restores,0);
  assert.equal(existsSync(join(f.options.workRoot,'site-a_lock')),false);
 }finally{f.close();}
});

test('durable journal retains lock after interrupted rollback, then explicit recovery restores code and data',async()=>{
 const f=fixture();try{
  const baseline=f.state(),peer=f.state(f.b),next=f.release('approved'),request=f.request(next);
  const interrupted=await runControlledUpdate(request,f.runtime({failHealth:true,failRestoreOnce:true}),f.options);
  assert.equal(interrupted.status,'recovery_required');assert.equal(f.journal(request).phase,'recovery_required');
  assert.equal(existsSync(join(f.options.workRoot,'site-a_lock')),true);assert.notEqual(f.state().code,baseline.code);
  const competing=f.request(next);
  assert.equal((await runControlledUpdate(competing,f.runtime(),f.options)).reason,'SITE_BUSY');
  const recovered=await recoverControlledUpdate(request.siteId,request.operationId,f.runtime(),f.options);
  assert.equal(recovered.status,'rolled_back');assert.equal(recovered.reason,'INTERRUPTED');
  assert.deepEqual(f.state(),baseline);assert.deepEqual(f.state(f.b),peer);assert.equal(f.journal(request).phase,'rolled_back');
  assert.equal(existsSync(join(f.options.workRoot,'site-a_lock')),false);
 }finally{f.close();}
});

test('corrupt backup cannot be used to restore or falsely claim success',async()=>{
 const f=fixture();try{
  const peer=f.state(f.b),request=f.request(f.release('approved'));
  const out=await runControlledUpdate(request,f.runtime({tamperBackup:true}),f.options);
  assert.equal(out.status,'recovery_required');assert.equal(f.a.stats.restores,0);
  const recovered=await recoverControlledUpdate(request.siteId,request.operationId,f.runtime(),f.options);
  assert.equal(recovered.status,'recovery_required');assert.equal(f.a.stats.restores,0);assert.equal(f.journal(request).phase,'recovery_required');
  assert.equal(existsSync(join(f.options.workRoot,'site-a_lock')),true);assert.deepEqual(f.state(f.b),peer);
 }finally{f.close();}
});


import {execFileSync} from 'node:child_process';
import {Registry,now} from '../src/database/connection.js';
import {hashPassword} from '../src/security/crypto.js';
import {buildApp} from '../src/app.js';
import {createWebsite,createSchema} from '../src/modules/websites/website.service.js';
import {stageRelease,templateHash,type StagedRelease} from '../src/modules/updates/staging.js';
import type {GitHubConnection,GitHubRelease} from '../src/modules/updates/github.js';
import type {UpdateRouteOptions} from '../src/routes/updates.js';

function fixtureFile(root:string,path:string,content:string){
 const to=join(root,path);mkdirSync(dirname(to),{recursive:true});writeFileSync(to,content);
}
function fixtureGit(root:string,...args:string[]){
 return execFileSync('git',['-C',root,...args],{encoding:'utf8',windowsHide:true,stdio:['ignore','pipe','pipe']}).trim();
}
function fixtureCommit(root:string,label:string){
 fixtureGit(root,'add','--all');fixtureGit(root,'commit','-m',label);return fixtureGit(root,'rev-parse','HEAD');
}

test('disposable API deployment installs real staged approved pair and records rollback without altering site version or peer',async()=>{
 const root=mkdtempSync(join(tmpdir(),'cf-update-engine-')),master=join(root,'master'),backend=join(master,'blog-cms-backend'),frontend=join(master,'blog-cms-frontend');
 const runtimeRoot=join(root,'test-runtimes'),options:EngineOptions={disposableRoot:root,workRoot:join(root,'engine-work')};
 const path=join(root,'registry.sqlite'),r=new Registry(path);let app:Awaited<ReturnType<typeof buildApp>>|undefined;
 try{
  r.migrate();
  for(const repo of [backend,frontend]){
   mkdirSync(repo,{recursive:true});fixtureGit(repo,'init');fixtureGit(repo,'config','user.email','fixture@example.test');fixtureGit(repo,'config','user.name','Fixture');
   for(const name of ['package.json','package-lock.json','tsconfig.json'])fixtureFile(repo,name,'{}');
  }
  for(const name of ['next.config.ts','next-env.d.ts','middleware.ts','eslint.config.mjs','backend/package.json','backend/tsconfig.json'])fixtureFile(frontend,name,'{}');
  for(const name of ['lib/data.ts','components/widget.tsx','backend/src/index.ts'])fixtureFile(frontend,name,'export const fixture=true;');
  fixtureFile(frontend,'public/brand.svg','<svg/>');
  function release(tag:string,version:string,broken=false):GitHubRelease{
   fixtureFile(backend,'src/app.js',code(version,broken));fixtureFile(frontend,'app/page.tsx','export const fixtureVersion='+JSON.stringify(version)+';');
   return {tag,name:'Disposable '+version,backendCommit:fixtureCommit(backend,version),frontendCommit:fixtureCommit(frontend,version),approved:true,publishedAt:'2026-12-29T00:00:00Z',notes:{backend:'fixture',frontend:'fixture'}};
  }
  const v1=release('v1.0.0','v1'),v2=release('v1.1.0','v2'),v3=release('v1.2.0','v3',true);
  fixtureFile(backend,'src/app.js',code('dirty-unapproved'));
  const base=await stageRelease(master,join(root,'initial-artifacts'),v1);
  const actor=randomUUID(),password='disposable-ui-api-password',origin='http://127.0.0.1:3002';
  r.run("INSERT INTO accounts VALUES(?,?,?,'super_admin','active',?)",actor,'fixture-admin@example.test',await hashPassword(password),now());
  const siteMap=new Map<string,{websiteId:string;siteId:string;siteRoot:string;codeRoot:string}>(),leased=new Set<string>();
  function newSite(suffix:string){
   const site=createWebsite(r,actor,randomUUID(),createSchema.parse({name:'Fixture site '+suffix,slug:'fixture-site-'+suffix,ownerEmail:'owner-'+suffix+'@example.test',demo:false}));
   const siteId='s'+site.id.replaceAll('-','').slice(0,24),siteRoot=join(runtimeRoot,siteId),codeRoot=join(siteRoot,'template');
   mkdirSync(siteRoot,{recursive:true});cpSync(base.directory,codeRoot,{recursive:true});
   const db=new DatabaseSync(join(siteRoot,'site.sqlite'));
   try{db.exec('CREATE TABLE site_data(site TEXT PRIMARY KEY,owner TEXT NOT NULL,content TEXT NOT NULL);');db.prepare('INSERT INTO site_data VALUES(?,?,?)').run(siteId,'owner-'+suffix,'fixture-content-'+suffix);}finally{db.close();}
   fixtureFile(siteRoot,'site-config.json',JSON.stringify({site:siteId,setting:'fixture-'+suffix}));fixtureFile(siteRoot,'media.txt','fixture-content-'+suffix);
   fixtureFile(siteRoot,'commits.json',JSON.stringify({backend:v1.backendCommit,frontend:v1.frontendCommit}));
   r.run("UPDATE websites SET status='active' WHERE id=?",site.id);r.run("UPDATE provisioning_jobs SET status='completed' WHERE website_id=?",site.id);
   r.run('INSERT INTO managed_sites(website_id,site_id,template_version,created_at,installed_release_tag,installed_backend_commit,installed_frontend_commit) VALUES(?,?,?,?,?,?,?)',site.id,siteId,base.checksum,now(),v1.tag,v1.backendCommit,v1.frontendCommit);
   const result={websiteId:site.id,siteId,siteRoot,codeRoot};siteMap.set(siteId,result);return result;
  }
  const site=newSite('a'),peer=newSite('b');
  const recorded=(websiteId:string)=>r.one('SELECT template_version,installed_release_tag,installed_backend_commit,installed_frontend_commit,last_successful_update_at FROM managed_sites WHERE website_id=?',websiteId);
  const fixtureState=(target:typeof site)=>({code:hashReleaseTree(target.codeRoot),siteData:protectedDigest(target.siteRoot),record:recorded(target.websiteId)});
  const initial=fixtureState(site),peerBefore=fixtureState(peer);
  const engineRuns:{siteId:string;tag:string;status:string;reason?:string}[]=[];
  const copySite=(from:string,to:string)=>{
   mkdirSync(to,{recursive:true});cpSync(join(from,'template'),join(to,'template'),{recursive:true});
   for(const name of ['site.sqlite','site-config.json','media.txt','commits.json'])copyFileSync(join(from,name),join(to,name));
  };
  const runtime:UpdateRuntime={kind:'disposable-fixture',async acquire(siteId):Promise<UpdateLease>{
   const target=siteMap.get(siteId);assert.ok(target);assert.equal(leased.has(siteId),false);leased.add(siteId);
   const {siteRoot,codeRoot}=target,codePath='blog-cms-backend/src/app.js';
   const pair=():CommitPair=>JSON.parse(readFileSync(join(siteRoot,'commits.json'),'utf8'));
   return {siteId,siteRoot,isolated:true,writesQuiesced:true,
    async inspect(){return {siteId,codeRoot,commits:pair(),protectedStateDigest:protectedDigest(siteRoot)};},
    async health(){
     const check=spawnSync(process.execPath,[join(codeRoot,codePath),join(siteRoot,'site.sqlite'),join(siteRoot,'site-config.json'),join(siteRoot,'media.txt')],{encoding:'utf8',windowsHide:true,timeout:5000});
     return check.status===0&&JSON.parse(check.stdout.trim()).site===siteId;
    },
    async backup(destination){copySite(siteRoot,destination);},
    async verifyBackup(source,baseline){
     const restored=mkdtempSync(join(tmpdir(),'cf-update-engine-'));
     try{copySite(source,restored);return {siteId,treeDigest:hashReleaseTree(join(restored,'template')),protectedStateDigest:protectedDigest(restored),verifiedRestore:JSON.stringify(JSON.parse(readFileSync(join(restored,'commits.json'),'utf8')))===JSON.stringify(baseline.commits)};}
     finally{deleteDisposable(restored);}
    },
    async build(candidate,output){
     const built=spawnSync(process.execPath,['--check',join(candidate,codePath)],{encoding:'utf8',windowsHide:true,timeout:5000});
     assert.equal(built.status,0);cpSync(candidate,join(output,'template'),{recursive:true});
    },
    async activate(candidate,output,commits){
     assert.equal(hashReleaseTree(join(output,'template')),hashReleaseTree(candidate));
     cpSync(join(output,'template'),codeRoot,{recursive:true});fixtureFile(siteRoot,'commits.json',JSON.stringify(commits));
    },
    async restore(source){copySite(source,siteRoot);},
    async release(){leased.delete(siteId);},
   };
  }};
  const feed:GitHubConnection={status:'ready',authMode:'anonymous',repositories:[{kind:'backend',status:'ready',defaultBranch:'main',branches:[],tags:[],releases:[]},{kind:'frontend',status:'ready',defaultBranch:'main',branches:[],tags:[],releases:[]}],releases:[v2,v3]};
  const execute:NonNullable<UpdateRouteOptions['execute']>=async(target,staged:StagedRelease)=>{
   assert.equal(templateHash(target.currentPath),target.expectedHash);assert.equal(templateHash(staged.directory),staged.checksum);
   const operationId=randomUUID(),answer=await runControlledUpdate({
    siteId:target.siteId,operationId,approvalId:randomUUID(),expectedBaseTreeDigest:hashReleaseTree(target.currentPath),
    release:{root:staged.directory,treeDigest:hashReleaseTree(staged.directory),commits:{backend:staged.backendCommit,frontend:staged.frontendCommit}},
   },runtime,options);
   engineRuns.push({siteId:target.siteId,tag:staged.tag,status:answer.status,reason:answer.reason});
   const success=answer.status==='completed',rollback=answer.status==='rolled_back';
   return {status:success?'success':rollback?'rollback':'failed',...(success||rollback?{backupRef:operationId}:{}),verificationStatus:success?'passed':'failed',rollbackStatus:rollback?'passed':'not_run',logs:[success?'Installed exact pinned fixture pair':rollback?'Verified restoration of previous fixture':'Fixture deployment blocked']};
  };
  app=await buildApp(r,{path,origin,secure:false,port:4002,host:'127.0.0.1',sessionMinutes:60},{masterRootOverride:master,fixtureRuntimeRoot:runtimeRoot,read:async()=>feed,approvedTags:[v2.tag,v3.tag],execute});
  const auth=await app.inject({method:'POST',url:'/api/auth/login',headers:{origin},payload:{email:'fixture-admin@example.test',password}});assert.equal(auth.statusCode,200);
  const headers={origin,cookie:String(auth.headers['set-cookie']).split(';')[0]!,'x-csrf-token':auth.json().csrf};
  const check=await app.inject({method:'POST',url:'/api/updates/check',headers});assert.equal(check.statusCode,200);assert.equal(check.json().deploymentEnabled,true);
  async function deploy(tag:string){
   const preview=await app!.inject({method:'POST',url:'/api/updates/preview',headers,payload:{websiteIds:[site.websiteId],tag}});assert.equal(preview.statusCode,200);assert.equal(preview.json().eligible,true,JSON.stringify(preview.json()));
   return app!.inject({method:'POST',url:'/api/updates/deploy',headers,payload:{websiteIds:[site.websiteId],tag,confirmation:'DEPLOY'}});
  }
  const updated=await deploy(v2.tag);assert.equal(updated.statusCode,200);assert.equal(updated.json().status,'success');assert.equal(engineRuns[0]?.status,'completed');
  const installed=fixtureState(site);
  assert.notEqual(installed.code,initial.code);assert.equal(installed.siteData,initial.siteData);assert.deepEqual(fixtureState(peer),peerBefore);
  assert.equal(installed.record!.installed_release_tag,v2.tag);assert.equal(installed.record!.installed_backend_commit,v2.backendCommit);assert.equal(installed.record!.installed_frontend_commit,v2.frontendCommit);assert.equal(installed.record!.template_version,templateHash(site.codeRoot));
  assert.ok(installed.record!.last_successful_update_at);
  assert.ok(readFileSync(join(backend,'src/app.js'),'utf8').includes('dirty-unapproved'));
  const failed=await deploy(v3.tag);assert.equal(failed.statusCode,200);assert.equal(failed.json().jobs[0].status,'rollback');assert.equal(engineRuns[1]?.status,'rolled_back');assert.equal(engineRuns[1]?.reason,'HEALTH_FAILED');
  assert.deepEqual(fixtureState(site),installed);assert.deepEqual(fixtureState(peer),peerBefore);
  const history=(await app.inject({url:'/api/updates',headers})).json().deployments;
  const good=history.find((row:{target_release:string})=>row.target_release===v2.tag),bad=history.find((row:{target_release:string})=>row.target_release===v3.tag);
  assert.equal(good.status,'success');assert.equal(good.verification_status,'passed');assert.ok(good.backup_ref);
  assert.equal(bad.status,'rollback');assert.equal(bad.previous_release,v2.tag);assert.equal(bad.verification_status,'failed');assert.equal(bad.rollback_status,'passed');assert.ok(bad.backup_ref);
  assert.equal(history.length,2);
 }finally{await app?.close();r.close();deleteDisposable(root);}
});
