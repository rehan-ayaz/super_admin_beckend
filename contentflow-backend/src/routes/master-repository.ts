import {execFile} from 'node:child_process';
import {promisify} from 'node:util';
import {join} from 'node:path';
import {z} from 'zod';
import type {FastifyInstance,FastifyRequest} from 'fastify';
import type {Registry} from '../database/connection.js';
import {now} from '../database/connection.js';
import type {Config} from '../config/environment.js';
import type {AdminGuard,RateLimit} from '../security/permissions.js';
import {digest} from '../security/crypto.js';
import {GitHubAuthorization,type GitHubAuthorizationOptions} from '../modules/updates/github-authorization.js';
import {parseGitHubOrigin,matchingLocalReferences,matchingRemoteRefs,listAccessibleRepositories,repositoryDetails,type GitHubReadOptions,type GitHubRepositoryDetails} from '../modules/updates/github.js';

type Kind='backend'|'frontend';
const kinds=['backend','frontend'] as const;
const invalid=(statusCode:number,message:string)=>Object.assign(new Error(message),{statusCode});
const run=promisify(execFile);
const kindSchema=z.enum(kinds);
const selectSchema=z.object({kind:kindSchema,url:z.string().trim().min(1).max(300)}).strict();
const testSchema=z.object({kind:kindSchema}).strict();
const connectSchema=z.object({clientId:z.string().trim().min(8).max(128).regex(/^[A-Za-z0-9._-]+$/)}).strict();
const safeUrl=(input:string)=>{const x=parseGitHubOrigin(input);return x?'https://github.com/'+x.owner+'/'+x.repo:null};
const nameKey=(url:string)=>safeUrl(url)?.toLowerCase()??'';
const blockedDetail=(url:string|null,message:string,status='disconnected')=>{
 const parsed=url?parseGitHubOrigin(url):null;
 return {name:parsed?.repo??null,fullName:parsed?parsed.owner+'/'+parsed.repo:null,url,visibility:null,defaultBranch:null,status,branches:[],tags:[],releases:[],latestCommit:null,error:{code:status,message}};
};
const parse=(value:unknown)=>{try{return JSON.parse(String(value)) as Record<string,unknown>}catch{return null}};
export type RepositoryRouteOptions={
 authOptions?:GitHubAuthorizationOptions;
 details?:typeof repositoryDetails;
 list?:typeof listAccessibleRepositories;
 localReferences?:typeof matchingLocalReferences;
 localOrigin?:(kind:Kind)=>Promise<string|null>;
 masterRootOverride?:string;
};
export type VersionRepositoryContext={revision:number;mode:'local'|'managed'|'disconnected';complete:boolean;originsMatch:boolean;authorized:boolean;readOptions:GitHubReadOptions;reason?:string};
export class MasterRepositoryManager{
 readonly auth:GitHubAuthorization;
 private readonly masterRoot:string|undefined;
 private busy=false;
 constructor(private readonly r:Registry,c:Config,private readonly opts:RepositoryRouteOptions={}){
  this.masterRoot=opts.masterRootOverride??c.masterRoot;this.auth=new GitHubAuthorization(r,opts.authOptions);
 }
 state(){const row=this.r.one('SELECT mode,revision FROM master_repository_settings WHERE id=1');return {mode:(row?.mode??'local') as 'local'|'managed'|'disconnected',revision:Number(row?.revision??0)}}
 invalidate(mode?:'local'|'managed'|'disconnected'){
  this.r.run('UPDATE master_repository_settings SET mode=COALESCE(?,mode),revision=revision+1,updated_at=? WHERE id=1',mode??null,now());
  this.r.run("UPDATE template_releases SET availability=CASE WHEN availability='conflict' THEN 'conflict' ELSE 'stale' END,approved=0");
  this.r.run('DELETE FROM template_update_state WHERE id=1');
 }
 private async local(kind:Kind){
  try{
   if(this.opts.localOrigin)return safeUrl(await this.opts.localOrigin(kind)??'');
   if(!this.masterRoot)return null;
   const x=await run('git',['-C',join(this.masterRoot,'blog-cms-'+kind),'config','--local','--get','remote.origin.url'],{windowsHide:true,timeout:5000,maxBuffer:8192});
   return safeUrl(x.stdout.trim());
  }catch{return null}
 }
 async effective(){
  const state=this.state();
  const local=await Promise.all(kinds.map(kind=>this.local(kind)));
  const rows=this.r.all('SELECT * FROM master_repository_slots');
  const slots=kinds.map((kind,i)=>{
   const row=rows.find(x=>x.kind===kind);
   const url=state.mode==='disconnected'?null:state.mode==='local'?local[i]??null:row?safeUrl(String(row.url)):null;
   const details=url&&row&&nameKey(String(row.url))===nameKey(url)?parse(row.details_json):null;
   return {kind,url,details,checkedAt:details&&row?String(row.checked_at):null,localUrl:local[i]??null};
  });
  const originsMatch=slots.every(x=>!!x.url&&!!x.localUrl&&nameKey(x.url)===nameKey(x.localUrl));
  return {...state,slots,originsMatch,complete:slots.every(x=>!!x.url)};
 }
 async snapshot(binding?:string,privateView=true){
  const state=await this.effective();
  const cached=this.r.one('SELECT connection_json,checked_at FROM template_update_state WHERE id=1'),cachedData=cached?parse(cached.connection_json):null;
  const cachedRepos=Array.isArray(cachedData?.repositories)?cachedData.repositories:[];
  const authorization=this.auth.status(privateView?binding:undefined);
  const publicAuthorization=privateView?authorization:{status:authorization.status,clientId:null,login:null};
  const repositories=state.slots.map(s=>{
   let base=s.details;
   if(!base&&state.mode==='local'&&s.url){
    const promised=cachedRepos.find(x=>x&&x.kind===s.kind);
    if(promised)base={...blockedDetail(s.url,'Git references only; authorize a read-only GitHub App for complete metadata',String(promised.status)),...promised,name:parseGitHubOrigin(s.url)?.repo??null,fullName:parseGitHubOrigin(s.url)?parseGitHubOrigin(s.url)!.owner+'/'+parseGitHubOrigin(s.url)!.repo:null,url:s.url,visibility:null,latestCommit:promised.branches?.find((b:{name:string})=>b.name===promised.defaultBranch)?.commit??null};
   }
   return {...(base??blockedDetail(s.url,s.url?'Repository configured; test connection to verify access':'No repository selected',s.url?'unverified':'disconnected')),kind:s.kind,url:s.url,localUrl:s.localUrl,checkedAt:s.checkedAt??(base&&cached?String(cached.checked_at):null)};
  });
  return {authorization:publicAuthorization,mode:state.mode,repositories,localSourcesMatch:state.originsMatch,message:state.mode==='disconnected'?'Local repository connection is disconnected. Existing Master sources and websites have not changed.':state.mode==='managed'&&!state.originsMatch?'Selected repository metadata is managed separately. Existing local Master sources are unchanged; deployment stays blocked until the source mapping is approved and validated.':'The current Master Template is split across backend and frontend repositories. Connecting or selecting repositories does not push, update, or deploy any code.'};
 }
 async list(actor?:string){
  const token=await this.auth.accessToken();
  if(!token)return {status:'blocked',repositories:[],error:{code:'authorization-required',message:'Connect your read-only GitHub App before listing private repositories.'}};
  const result=await (this.opts.list??listAccessibleRepositories)(token);
  if(result.status==='blocked'&&['forbidden','authentication'].includes(result.error?.code??'')){
   this.auth.rejectPermissions(actor);this.r.tx(()=>this.invalidate());
  }
  return result;
 }
 private async metadata(kind:Kind,url:string,localUrl:string|null,token:string|null){
  const direct=await (this.opts.details??repositoryDetails)(url,token??undefined);
  if(direct.status!=='blocked'||token||this.auth.status().status!=='disconnected'||!this.masterRoot||!localUrl||nameKey(url)!==nameKey(localUrl))return direct;
  // A manually re-selected local repository can still provide Git refs. Never
  // substitute them for an App permission failure or a different repository.
  if(!['repository-unavailable','network','rate-limited','forbidden'].includes(direct.error?.code??''))return direct;
  try{
   const refs=await (this.opts.localReferences??matchingLocalReferences)(join(this.masterRoot,'blog-cms-'+kind),url);
   return {...direct,...refs,status:'partial',metadataSource:'git-ls-remote',
    latestCommit:refs.branches.find(x=>x.name===refs.defaultBranch)?.commit??null,
    error:{code:'app-required',message:'Local Git access verified. Connect a read-only GitHub App to view private repository details and releases.'}};
  }catch{return direct}
 }
 private save(kind:Kind,url:string,details:GitHubRepositoryDetails|Record<string,unknown>){
  this.r.run('INSERT INTO master_repository_slots(kind,url,details_json,checked_at) VALUES(?,?,?,?) ON CONFLICT(kind) DO UPDATE SET url=excluded.url,details_json=excluded.details_json,checked_at=excluded.checked_at',kind,url,JSON.stringify(details),now());
 }
 private async safeExclusive<T>(fn:()=>Promise<T>){
  if(this.busy)throw invalid(409,'A repository operation is already running. Try again shortly.');
  this.busy=true;try{return await fn()}finally{this.busy=false}
 }
 async select(kind:Kind,raw:string,binding:string){
  const url=safeUrl(raw);if(!url)throw invalid(400,'Enter a GitHub repository URL such as https://github.com/owner/repo (no credentials or path).');
  return this.safeExclusive(async()=>{
   const state=await this.effective(),other=state.slots.find(x=>x.kind!==kind);
   if(other?.url&&nameKey(other.url)===nameKey(url))throw invalid(409,'The current Master uses separate backend and frontend repositories. Select a distinct repository for each.');
   const details=await this.metadata(kind,url,state.slots.find(s=>s.kind===kind)?.localUrl??null,await this.auth.accessToken());
   if(this.state().revision!==state.revision)throw invalid(409,'Connection changed during verification. Refresh and retry.');
   this.r.tx(()=>{
    if(state.mode==='local')for(const s of state.slots)if(s.kind!==kind&&s.url)this.save(s.kind,s.url,s.details??blockedDetail(s.url,'Test connection to confirm access','unverified'));
    this.save(kind,url,details);this.invalidate('managed');
   });
   return this.snapshot(binding);
  });
 }
 async refresh(binding:string,kind?:Kind){
  return this.safeExclusive(async()=>{
   const state=await this.effective();
   if(state.mode==='disconnected')return this.snapshot(binding);
   const targets=state.slots.filter(s=>s.url&&(!kind||s.kind===kind));
   const token=await this.auth.accessToken();
   const observed=await Promise.all(targets.map(async s=>{
    const details=await this.metadata(s.kind,s.url!,s.localUrl,token);
    return {slot:s,details};
   }));
   if(this.state().revision!==state.revision)throw invalid(409,'Connection changed while checking. Refresh and retry.');
   this.r.tx(()=>{for(const x of observed)this.save(x.slot.kind,x.slot.url!,x.details);if(observed.some(x=>x.details.status==='blocked'||JSON.stringify(x.slot.details?.tags??[])!==JSON.stringify(x.details.tags)))this.invalidate();});
   return this.snapshot(binding);
  });
 }
 disconnect(actor:string,binding:string){
  this.auth.disconnect(actor);
  this.r.tx(()=>{this.r.run('DELETE FROM master_repository_slots');this.invalidate('disconnected');});
  return this.snapshot(binding);
 }
 async start(clientId:string,actor:string,binding:string){
  const result=await this.auth.start(clientId,actor,binding);
  this.r.tx(()=>this.invalidate());
  return result;
 }
 async poll(actor:string,binding:string){
  const before=this.auth.status(binding).status,result=await this.auth.poll(actor,binding);
  if(before==='pending'&&result.status==='connected'&&this.auth.status(binding).status==='connected')this.r.tx(()=>{
   if(this.state().mode==='disconnected')this.invalidate('local');else this.invalidate();
  });
  return result;
 }
 cancel(actor:string,binding:string){const result=this.auth.cancel(actor,binding);this.r.tx(()=>this.invalidate());return result}
 async versionContext():Promise<VersionRepositoryContext>{
  const state=await this.effective();
  if(state.mode==='disconnected')return {...state,authorized:false,readOptions:{token:'',approvedTags:[]},reason:'Master repository connection is disconnected'};
  if(!state.complete&&state.mode==='managed')return {...state,authorized:false,readOptions:{token:'',approvedTags:[]},reason:'Select and verify both backend and frontend repositories'};
  const authState=this.auth.status(),token=await this.auth.accessToken();let verifiedToken:string|undefined;
  if(token){
   const list=await (this.opts.list??listAccessibleRepositories)(token);
   if(list.status==='ready'&&state.slots.every(s=>s.url&&list.repositories.some(x=>nameKey(x.url)===nameKey(s.url!))))verifiedToken=token;
   else if(list.status==='blocked'&&['forbidden','authentication'].includes(list.error?.code??'')){this.auth.rejectPermissions();this.r.tx(()=>this.invalidate());}
  }
  // Managed selections only use local Git for the exact original source pair.
  const readOptions:GitHubReadOptions=state.mode==='local'?
   {...(verifiedToken?{token:verifiedToken}:authState.clientId?{token:''}:{})}:
   {token:verifiedToken??'',originReader:async repoPath=>{const slot=state.slots.find(s=>repoPath.endsWith('blog-cms-'+s.kind));if(!slot?.url)throw invalid(409,'Repository not selected');return slot.url},
    lsRemoteReader:async(repoPath,location)=>{
     if(!state.originsMatch||token||authState.status!=='disconnected')throw new Error('Local Git references unavailable');
     return matchingRemoteRefs(repoPath,location);
    }};
  return {...state,authorized:!!verifiedToken,readOptions,reason:!state.originsMatch?'Selected repositories differ from the existing local Master sources':undefined};
 }
}
export function registerMasterRepository(app:FastifyInstance,r:Registry,c:Config,admin:AdminGuard,limit:RateLimit,opts:RepositoryRouteOptions={}){
 const manager=new MasterRepositoryManager(r,c,opts),cookieName=c.secure?'__Host-cf_super_session':'cf_super_session';
 const binding=(req:FastifyRequest)=>digest(req.cookies[cookieName]??'');
 const isSuper=(id:string)=>r.one('SELECT role FROM accounts WHERE id=?',id)?.role==='super_admin';
 function actor(req:FastifyRequest,write=false){const id=admin(req,write);if(!isSuper(id))throw invalid(403,'Super Admin permission required');return id;}
 app.get('/api/master-repository',async req=>{const id=admin(req);return manager.snapshot(binding(req),isSuper(id));});
 app.get('/api/master-repository/repositories',async req=>{const id=actor(req);limit('github-list:'+id,6,60000);return manager.list(id);});
 app.post('/api/master-repository/connect',async req=>{const id=actor(req,true);limit('github-connect:'+id,5,60000);return manager.start(connectSchema.parse(req.body).clientId,id,binding(req));});
 app.post('/api/master-repository/poll',async req=>{const id=actor(req,true);limit('github-poll:'+id,25,60000);return manager.poll(id,binding(req));});
 app.post('/api/master-repository/cancel',async req=>{const id=actor(req,true);return manager.cancel(id,binding(req));});
 app.post('/api/master-repository/disconnect',async req=>{const id=actor(req,true);return manager.disconnect(id,binding(req));});
 app.post('/api/master-repository/select',async req=>{const id=actor(req,true);limit('github-select:'+id,5,60000);const b=selectSchema.parse(req.body);const result=await manager.select(b.kind,b.url,binding(req));r.audit(id,'github.repository_selection',b.kind,'success','Repository metadata configured; no code changes');return result;});
 app.post('/api/master-repository/test',async req=>{const id=actor(req,true);limit('github-test:'+id,6,60000);return manager.refresh(binding(req),testSchema.parse(req.body).kind);});
 app.post('/api/master-repository/refresh',async req=>{const id=actor(req,true);limit('github-refresh:'+id,4,60000);return manager.refresh(binding(req));});
 return manager;
}
