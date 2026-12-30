import {randomUUID} from 'node:crypto';
import {execFile} from 'node:child_process';
import {promisify} from 'node:util';
import {dirname,join,resolve,sep} from 'node:path';
import {existsSync} from 'node:fs';
import {z} from 'zod';
import type {FastifyInstance,FastifyRequest} from 'fastify';
import {Registry,now} from '../database/connection.js';
import type {Config} from '../config/environment.js';
import type {AdminGuard,RateLimit} from '../security/permissions.js';
import type {MasterRepositoryManager} from './master-repository.js';
import {isReleaseTag,readGitHub,type GitHubConnection,type GitHubRelease} from '../modules/updates/github.js';
import {stageRelease,codeOnlyCompatibility,templateHash,type StagedRelease} from '../modules/updates/staging.js';

const error=(statusCode:number,message:string)=>Object.assign(new Error(message),{statusCode});
const run=promisify(execFile);
const safeSite=/^s[a-f0-9]{24}$/;
const blockedRuntime='Managed CMS rollout is blocked until a staged runtime adapter, database backup restore and health/rollback are verified. No existing website is changed.';
const checkSchema=z.object({websiteIds:z.array(z.uuid()).min(1).max(50).refine(ids=>new Set(ids).size===ids.length),tag:z.string().refine(isReleaseTag)}).strict();
const deploySchema=checkSchema.extend({confirmation:z.literal('DEPLOY')});
const selectedRoles=():Set<string>=>new Set((process.env.CF_UPDATE_APPROVED_TAGS??'').split(/[,\s]+/).filter(isReleaseTag));
const initialConnection={status:'unchecked',authMode:'anonymous',repositories:['backend','frontend'].map(kind=>({kind,status:'unchecked',defaultBranch:null,branches:[],tags:[],releases:[]})),releases:[]};

export type UpdateRouteOptions={
 read?:typeof readGitHub;
 stage?:typeof stageRelease;
 fixtureRuntimeRoot?:string;
 masterRootOverride?:string;
 // Dependency injection only; not enabled by any real environment variable.
 // Runtime must install/exercise the staged artifact and verify rollback itself.
 execute?: (site:{websiteId:string;siteId:string;currentPath:string;expectedHash:string},release:StagedRelease)=>Promise<{status:'success'|'failed'|'rollback';backupRef?:string;verificationStatus:string;rollbackStatus:string;logs:string[]}>;
 approvedTags?:readonly string[];
};
const parseJson=(s:unknown,fallback:unknown)=>{try{return JSON.parse(String(s))}catch{return fallback}};
const versionOrder=(a:string,b:string)=>{const x=a.slice(1).split('.').map(BigInt),y=b.slice(1).split('.').map(BigInt);for(let i=0;i<3;i++)if(x[i]!==y[i])return x[i]!>y[i]!?-1:1;return 0};
async function cleanMasterVersion(root:string,release:GitHubRelease[]){
 try{
  const states=await Promise.all(['blog-cms-backend','blog-cms-frontend'].map(async folder=>{
   const cwd=join(root,folder),opts={windowsHide:true,timeout:5000,maxBuffer:2*1024*1024};
   const [head,dirty]=await Promise.all([run('git',['-C',cwd,'rev-parse','HEAD'],opts),run('git',['-C',cwd,'status','--porcelain'],opts)]);
   return {commit:head.stdout.trim(),dirty:!!dirty.stdout.trim()};
  }));
  if(states.some(x=>x.dirty))return null;
  return release.find(x=>x.backendCommit===states[0]?.commit&&x.frontendCommit===states[1]?.commit)?.tag??null;
 }catch{return null}
}
export function registerVersionUpdates(app:FastifyInstance,r:Registry,c:Config,admin:AdminGuard,limit:RateLimit,opts:UpdateRouteOptions={},repositoryManager?:MasterRepositoryManager){
 const masterRoot=opts.masterRootOverride??c.masterRoot,localRoot=resolve(dirname(c.path)),artifactRoot=join(localRoot,'version-artifacts'),runtimeRoot=opts.execute&&opts.fixtureRuntimeRoot?resolve(opts.fixtureRuntimeRoot):join(localRoot,'provisioned-sites');
 const allowed=()=>opts.approvedTags?new Set(opts.approvedTags.filter(isReleaseTag)):selectedRoles();
 let checking=false;const activeDeployments=new Set<string>();
 // A durable in-progress row after restart is not success. Do not automatically
 // restore a live site or assume a database migration can be reversed.
 app.addHook('onReady',async()=>{r.run("UPDATE version_deployments SET status='failed',finished_at=?,error_code='INTERRUPTED_RECOVERY_REQUIRED',verification_status='not_run',rollback_status='manual_recovery_required' WHERE status IN ('pending','in_progress')",now());});
 function releaseRows(){
  const approval=allowed();
  return r.all('SELECT * FROM template_releases').map(row=>({tag:String(row.tag),name:String(row.name),approved:row.availability==='available'&&Date.now()-Date.parse(String(row.checked_at))<=900000&&Boolean(row.approved)&&approval.has(String(row.tag)),backendCommit:String(row.backend_commit),frontendCommit:String(row.frontend_commit),publishedAt:row.published_at,notes:parseJson(row.notes_json,{backend:'',frontend:''}),availability:row.availability==='available'&&Date.now()-Date.parse(String(row.checked_at))>900000?'stale':String(row.availability),checkedAt:String(row.checked_at)})).sort((a,b)=>versionOrder(a.tag,b.tag));
 }
 function snapshot(){
  const state=r.one('SELECT * FROM template_update_state WHERE id=1'),releases=releaseRows();
  const websites=r.all('SELECT w.id,w.name,w.slug,w.status,d.hostname,m.site_id,m.template_version,m.installed_release_tag,m.last_successful_update_at FROM websites w LEFT JOIN domains d ON d.website_id=w.id LEFT JOIN managed_sites m ON m.website_id=w.id ORDER BY w.created_at DESC LIMIT 500');
  const deployments=r.all('SELECT j.*,w.name AS website_name FROM version_deployments j JOIN websites w ON w.id=j.website_id ORDER BY j.started_at DESC LIMIT 500').map(j=>({...j,logs:parseJson(j.logs,[])}));
  return {connection:state?parseJson(state.connection_json,initialConnection):repositoryManager?.state().mode==='disconnected'?{...initialConnection,status:'disconnected'}:initialConnection,currentMaster:state?.current_master??null,latestApproved:releases.find(x=>x.approved)?.tag??null,checkedAt:state?.checked_at??null,websites,releases,deployments,deploymentEnabled:!!opts.execute,deploymentReason:opts.execute?'An explicitly injected isolated runtime adapter is available.':blockedRuntime};
 }
 function store(connection:GitHubConnection,currentMaster:string|null){
  const time=now(),approval=allowed();
  r.tx(()=>{
   r.run("UPDATE template_releases SET availability=CASE WHEN availability='conflict' THEN 'conflict' ELSE 'stale' END,approved=0,checked_at=?",time);
   for(const v of connection.releases){
    if(!isReleaseTag(v.tag)||!/^[a-f0-9]{40}$/.test(v.backendCommit)||!/^[a-f0-9]{40}$/.test(v.frontendCommit))continue;
    const prior=r.one('SELECT backend_commit,frontend_commit,availability FROM template_releases WHERE tag=?',v.tag);
    if(prior&&(prior.backend_commit!==v.backendCommit||prior.frontend_commit!==v.frontendCommit||prior.availability==='conflict')){
     r.run("UPDATE template_releases SET availability='conflict',approved=0,checked_at=? WHERE tag=?",time,v.tag);continue;
    }
    r.run("INSERT INTO template_releases VALUES(?,?,?,?,?,?,?, ?,?) ON CONFLICT(tag) DO UPDATE SET name=excluded.name,published_at=excluded.published_at,notes_json=excluded.notes_json,availability='available',approved=excluded.approved,checked_at=excluded.checked_at",
     v.tag,v.name,v.backendCommit,v.frontendCommit,v.publishedAt,JSON.stringify(v.notes),'available',v.approved&&approval.has(v.tag)?1:0,time);
   }
   r.run('INSERT INTO template_update_state VALUES(1,?,?,?) ON CONFLICT(id) DO UPDATE SET connection_json=excluded.connection_json,current_master=excluded.current_master,checked_at=excluded.checked_at',JSON.stringify(connection),currentMaster,time);
  });
 }
 async function check(){
  if(!masterRoot)throw error(503,'Master source repository not configured');
  if(checking)throw error(409,'Update check already running');
  checking=true;
  try{
   const context=repositoryManager?await repositoryManager.versionContext():undefined;
   if(context?.mode==='disconnected')throw error(409,'Master Template Repository connection is disconnected. Connect it in the repository manager first.');
   if(context?.mode==='managed'&&!context.complete)throw error(409,'Select both backend and frontend repositories in the repository manager first.');
   const mapped=context?.mode==='managed'&&!context.originsMatch;
   const connection=await (opts.read??readGitHub)(masterRoot,{...context?.readOptions,approvedTags:mapped?[]:[...allowed()]});
   // Selection of different repos is metadata-only until local source mapping is validated.
   const verified=mapped?{...connection,releases:[]}:connection;
   const current=mapped?null:await cleanMasterVersion(masterRoot,verified.releases);
   if(context&&repositoryManager?.state().revision!==context.revision)throw error(409,'Repository connection changed during the update check. Refresh and retry.');
   store(verified,current);return snapshot();
  }finally{checking=false;}
 }
 function target(tag:string){
  const t=releaseRows().find(x=>x.tag===tag);
  return t?.approved?t:null;
 }
 function siteRow(id:string){
  return r.one('SELECT w.id,w.name,w.status,m.site_id,m.template_version,m.installed_release_tag,m.port_base,m.preview_url,j.status AS job_status FROM websites w LEFT JOIN managed_sites m ON m.website_id=w.id LEFT JOIN provisioning_jobs j ON j.website_id=w.id WHERE w.id=?',id);
 }
 async function preview(input:z.infer<typeof checkSchema>){
  const release=target(input.tag),sites=input.websiteIds.map(id=>({id,row:siteRow(id),reasons:[] as string[],changedFiles:0}));
  for(const item of sites){
   if(!item.row)throw error(404,'Website not found');
   if(!release)item.reasons.push('Target is not a currently available, explicitly approved coordinated release');
   if(!safeSite.test(String(item.row.site_id))||!item.row.template_version)item.reasons.push('Website has no verified managed template snapshot');
   if(item.row.status!=='active'||item.row.job_status!=='completed')item.reasons.push('Website provisioning is not in a verified active state');
   if(item.row.installed_release_tag===input.tag)item.reasons.push('This release is already installed');
   if(activeDeployments.has(item.id))item.reasons.push('Another deployment is in progress');
  }
  const mapping=repositoryManager?await repositoryManager.effective():undefined;
  if(mapping?.mode==='disconnected'||mapping?.mode==='managed'&&!mapping.originsMatch)for(const item of sites)item.reasons.push('Repository selection is disconnected or differs from the local Master source. Stage/deploy remains blocked until the mapping is verified.');
  let artifact:StagedRelease|undefined;
  if(release&&masterRoot&&sites.some(x=>!x.reasons.length)){
   try{const context=repositoryManager?await repositoryManager.versionContext():undefined;artifact=await (opts.stage??stageRelease)(masterRoot,artifactRoot,release,{token:context?.readOptions.token});}catch{for(const x of sites)if(!x.reasons.length)x.reasons.push('Exact approved source could not be staged and verified');}
  }
  for(const item of sites){
   if(!artifact||item.reasons.length)continue;
   const row=item.row!,path=resolve(runtimeRoot,String(row.site_id),'template');
   if(!path.startsWith(runtimeRoot+sep)){item.reasons.push('Invalid managed source path');continue;}
   try{const result=codeOnlyCompatibility(path,artifact.directory,String(row.template_version));item.changedFiles=result.changedFiles;item.reasons.push(...result.reasons);}catch{item.reasons.push('Pinned source or compatibility check failed');}
  }
  if(!opts.execute)for(const item of sites)item.reasons.push(blockedRuntime);
  const result={tag:input.tag,eligible:sites.every(x=>x.reasons.length===0),sites:sites.map(x=>({websiteId:x.id,name:String(x.row?.name??'Website'),eligible:x.reasons.length===0,reasons:x.reasons,changedFiles:x.changedFiles})),artifact};
  return result;
 }
 function publicPreview(result:Awaited<ReturnType<typeof preview>>){return {tag:result.tag,eligible:result.eligible,sites:result.sites};}
 const jobId=(req:FastifyRequest)=>z.uuid().parse((req.params as {id:string}).id);
 app.get('/api/updates',async req=>{admin(req);return snapshot();});
 app.post('/api/updates/check',async req=>{const actor=admin(req,true);limit('updates-check:'+actor,4,60000);const result=await check();r.audit(actor,'version.check',null,'success','Connection metadata checked');return result;});
 app.post('/api/updates/preview',async req=>{const actor=admin(req,true);limit('updates-preview:'+actor,5,60000);return publicPreview(await preview(checkSchema.parse(req.body)));});
 app.post('/api/updates/deploy',async(req,reply)=>{
  const actor=admin(req,true);limit('updates-deploy:'+actor,3,60000);const input=deploySchema.parse(req.body);
  // Real existing runtime remains blocked. Never fabricate a release, backup or success.
  if(!opts.execute){
   const release=target(input.tag);
   if(release){r.tx(()=>{for(const websiteId of input.websiteIds){const row=siteRow(websiteId);if(!row)continue;r.run("INSERT INTO version_deployments(id,website_id,previous_release,target_release,backend_commit,frontend_commit,status,requested_by,started_at,finished_at,error_code,logs) VALUES(?,?,?,?,?,?,'blocked',?,?,?,?,?)",randomUUID(),websiteId,row.installed_release_tag?String(row.installed_release_tag):null,input.tag,release.backendCommit,release.frontendCommit,actor,now(),now(),'RUNTIME_ADAPTER_UNVALIDATED',JSON.stringify([blockedRuntime]));}});}
   r.audit(actor,'version.deploy',null,'failure','Managed runtime update blocked');return reply.code(409).send({status:'blocked',message:blockedRuntime});
  }
  const prepared=await preview(input);
  if(!prepared.sites.some(site=>site.eligible)||!prepared.artifact)return reply.code(409).send({status:'blocked',message:'Preview compatibility requirements not satisfied',sites:prepared.sites});
  const artifact=prepared.artifact;const jobs:{websiteId:string;status:string}[]=[];
  for(const item of prepared.sites){
   if(!item.eligible){jobs.push({websiteId:item.websiteId,status:'blocked'});continue;}
   const approved=target(input.tag);if(!approved||approved.backendCommit!==artifact.backendCommit||approved.frontendCommit!==artifact.frontendCommit){jobs.push({websiteId:item.websiteId,status:'blocked'});continue;}
   const row=siteRow(item.websiteId);if(!row||activeDeployments.has(item.websiteId)||row.status!=='active'||!safeSite.test(String(row.site_id))){jobs.push({websiteId:item.websiteId,status:'blocked'});continue;}
   const id=randomUUID(),currentPath=resolve(runtimeRoot,String(row.site_id),'template'),hash=String(row.template_version);
   if(!currentPath.startsWith(runtimeRoot+sep)||!existsSync(currentPath)||templateHash(currentPath)!==hash){jobs.push({websiteId:item.websiteId,status:'blocked'});continue;}
   activeDeployments.add(item.websiteId);
   r.run("INSERT INTO version_deployments(id,website_id,previous_release,target_release,backend_commit,frontend_commit,status,requested_by,started_at) VALUES(?,?,?,?,?,?,'in_progress',?,?)",id,item.websiteId,row.installed_release_tag?String(row.installed_release_tag):null,input.tag,artifact.backendCommit,artifact.frontendCommit,actor,now());
   try{
    const result=await opts.execute({websiteId:item.websiteId,siteId:String(row.site_id),currentPath,expectedHash:hash},artifact);
    const verified=result.status==='success'&&result.verificationStatus==='passed'&&existsSync(currentPath)&&templateHash(currentPath)===artifact.checksum;
    const status=verified?'success':result.status==='rollback'?'rollback':'failed';
    r.tx(()=>{
     if(verified)r.run('UPDATE managed_sites SET template_version=?,installed_release_tag=?,installed_backend_commit=?,installed_frontend_commit=?,last_successful_update_at=? WHERE website_id=?',artifact.checksum,artifact.tag,artifact.backendCommit,artifact.frontendCommit,now(),item.websiteId);
     r.run('UPDATE version_deployments SET status=?,finished_at=?,backup_ref=?,migration_status=?,verification_status=?,rollback_status=?,error_code=?,logs=? WHERE id=?',status,now(),result.backupRef&&/^[A-Za-z0-9_-]{1,100}$/.test(result.backupRef)?result.backupRef:null,'not_required',verified?'passed':'failed',result.rollbackStatus,verified?null:'UPDATE_NOT_VERIFIED',JSON.stringify(result.logs.slice(0,50).map(line=>/^[A-Za-z0-9 _.,:;()/-]{1,180}$/.test(line)&&!/(?:password|credential|secret|token|authorization|Bearer)/i.test(line)?line:"[sanitized deployment event]")),id);
     r.audit(actor,'version.deploy',item.websiteId,verified?'success':'failure',verified?'Installed code verified':'Update not verified');
    });
    jobs.push({websiteId:item.websiteId,status});
   }catch{r.run("UPDATE version_deployments SET status='failed',finished_at=?,error_code='UPDATE_FAILED',verification_status='failed' WHERE id=?",now(),id);jobs.push({websiteId:item.websiteId,status:'failed'});}
   finally{activeDeployments.delete(item.websiteId);}
  }
  return {status:jobs.every(j=>j.status==='success')?'success':'partial',message:'Independent deployment results recorded',jobs};
 });
 // Retry/rollback are explicitly guarded: no automatic restoration of an
 // irreversible or unverified database migration. Real runtime has no adapter.
 for(const action of ['retry','rollback'] as const)app.post('/api/updates/deployments/:id/'+action,async(req,reply)=>{
  const actor=admin(req,true),id=jobId(req);if(!r.one('SELECT id FROM version_deployments WHERE id=?',id))throw error(404,'Deployment not found');
  r.audit(actor,'version.'+action,id,'failure','Manual action requires verified runtime adapter and backup journal');
  return reply.code(409).send({status:'blocked',message:'Retry or rollback requires a verified runtime adapter and compatible backup journal. No data changed.'});
 });
}