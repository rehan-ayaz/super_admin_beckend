import { execFile } from 'node:child_process';
import { join } from 'node:path';
import { promisify } from 'node:util';

export type GitHubKind = 'backend' | 'frontend';
export type GitHubReadErrorCode = 'invalid-origin' | 'authentication' | 'forbidden' | 'rate-limited' | 'repository-unavailable' | 'network' | 'metadata-invalid' | 'metadata-limit' | 'request-failed';
export type GitHubRef = {name:string;commit:string};
export type GitHubRepositoryRelease = {
 tag:string;name:string;notes:string;publishedAt:string|null;draft:boolean;prerelease:boolean;
};
export type GitHubRepository = {
 kind:GitHubKind;status:'ready'|'partial'|'blocked';defaultBranch:string|null;
 metadataSource?:'rest'|'git-ls-remote';
 branches:GitHubRef[];tags:GitHubRef[];releases:GitHubRepositoryRelease[];
 error?:{code:GitHubReadErrorCode;message:string};
};
export type GitHubRelease = {
 tag:string;name:string;approved:boolean;backendCommit:string;frontendCommit:string;
 publishedAt:string;notes:{backend:string;frontend:string};
};
export type GitHubConnection = {
 status:'ready'|'partial'|'blocked';authMode:'token'|'anonymous';gitCredentialFallback?:boolean;
 repositories:[GitHubRepository,GitHubRepository];releases:GitHubRelease[];
};
export type GitHubReadOptions = {
 fetch?:typeof fetch;
 /** Test injection / explicitly provided server-side secret, never a client parameter. */
 token?:string;
 /** Test injection / explicitly supplied trusted server-side configuration. */
 approvedTags?:readonly string[];
 originReader?:(repoPath:string)=>Promise<string>;
 /** Test injection for a read-only, noninteractive Git ref query. */
 lsRemoteReader?:(repoPath:string,location:{owner:string;repo:string},origin:string)=>Promise<string>;
 timeoutMs?:number;
};
const errors:Record<GitHubReadErrorCode,string> = {
 'invalid-origin':'A local repository has no supported credential-free GitHub origin.',
 authentication:'GitHub authentication failed. Check the server-side read-only token.',
 forbidden:'GitHub denied access. Check repository read permissions.',
 'rate-limited':'GitHub metadata rate limit reached. Try again later.',
 'repository-unavailable':'GitHub repository is unavailable. Private repositories require an authorized read-only token.',
 network:'GitHub metadata request could not be completed.',
 'metadata-invalid':'GitHub metadata was incomplete or invalid.',
 'metadata-limit':'GitHub metadata exceeds the safe retrieval limit.',
 'request-failed':'GitHub metadata request failed.',
};
class ReadError extends Error {
 constructor(readonly code:GitHubReadErrorCode){super(errors[code])}
}
const fail=(code:GitHubReadErrorCode):never=>{throw new ReadError(code)};
const run=promisify(execFile);
const shaPattern=/^[a-f0-9]{40}$/i;
const versionPattern=/^v(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/;
export function isReleaseTag(value:string){return value.length<=64&&!/\s/.test(value)&&versionPattern.test(value)}
type Obj=Record<string,unknown>;
function obj(value:unknown):Obj {
 if(!value||typeof value!=='object'||Array.isArray(value))return fail('metadata-invalid');
 return value as Obj;
}
export function parseGitHubOrigin(origin:string):{owner:string;repo:string}|null{
 // Never accept credentials, alternate hosts/ports, queries, fragments or redirects.
 // The ssh forms are converted to the fixed HTTPS REST host, not executed.
 const matched=origin.trim().match(/^(?:https:\/\/github\.com\/|git@github\.com:|ssh:\/\/git@github\.com\/)([a-zA-Z0-9](?:[a-zA-Z0-9-]{0,38}))\/([a-zA-Z0-9_.-]{1,104})$/i);
 if(!matched)return null;
 const owner=matched[1]!,repo=matched[2]!.replace(/\.git$/i,'');
 if(!repo||repo==='.'||repo==='..'||repo.length>100)return null;
 return {owner,repo};
}
async function localOrigin(path:string):Promise<string>{
 try{
  const result=await run('git',['-C',path,'config','--local','--get','remote.origin.url'],{windowsHide:true,timeout:5000,maxBuffer:8192});
  return result.stdout;
 }catch{return fail('invalid-origin')}
}
async function localRemoteRefs(repoPath:string,location:{owner:string;repo:string},origin:string):Promise<string>{
 // Git may use its already-configured credential helper. The application never requests,
 // reads, persists or logs the helper's secrets. A failed query remains blocked.
 const env:NodeJS.ProcessEnv={...process.env,GIT_TERMINAL_PROMPT:'0',GCM_INTERACTIVE:'never',GIT_ASKPASS:'',SSH_ASKPASS:'',GIT_SSH_COMMAND:'ssh -o BatchMode=yes -o StrictHostKeyChecking=yes',GIT_SSH_VARIANT:'ssh'};
 for(const key of Object.keys(env))if(/^(?:GIT_TRACE|GCM_TRACE|GIT_CURL_VERBOSE|GIT_CONFIG_(?:COUNT|KEY_|VALUE_|PARAMETERS)|GIT_(?:DIR|WORK_TREE|COMMON_DIR)$)/i.test(key))delete env[key];
 const url=origin.trim();
 const validated=parseGitHubOrigin(url);if(!validated||validated.owner!==location.owner||validated.repo!==location.repo)return fail('invalid-origin');
 const common=['-C',repoPath,'-c','protocol.allow=never','-c','protocol.https.allow=always','-c','protocol.ssh.allow=always','-c','http.followRedirects=false','-c','core.askPass='];
 const settings={windowsHide:true,timeout:18000,maxBuffer:1024*1024,env};
 // --get-url performs no network operation. Refuse unexpected local URL rewrites.
 try{
  const resolved=await run('git',[...common,'ls-remote','--get-url',url],settings);
  if(resolved.stdout.trim()!==url)return fail('invalid-origin');
  const result=await run('git',[...common,'ls-remote','--symref',url,'HEAD','refs/heads/*','refs/tags/*'],settings);
  return result.stdout;
 }catch{return fail('repository-unavailable')}
}
// Re-check the real origin immediately before using local Git credentials.
export async function matchingRemoteRefs(repoPath:string,location:{owner:string;repo:string}){
 const origin=await localOrigin(repoPath);
 const parsed=parseGitHubOrigin(origin);
 if(!parsed||parsed.owner.toLowerCase()!==location.owner.toLowerCase()||parsed.repo.toLowerCase()!==location.repo.toLowerCase())return fail('invalid-origin');
 return localRemoteRefs(repoPath,parsed,origin);
}
export async function matchingLocalReferences(repoPath:string,url:string){
 const location=parseGitHubOrigin(url);
 if(!location)return fail('invalid-origin');
 return parseRemoteRefs(await matchingRemoteRefs(repoPath,location),'');
}
function parseRemoteRefs(value:string,token:string):{defaultBranch:string|null;branches:GitHubRef[];tags:GitHubRef[]}{
 if(value.length>1024*1024)return fail('metadata-limit');
 let defaultBranch:string|null=null;
 const branches=new Map<string,string>(),rawTags=new Map<string,string>(),peeledTags=new Map<string,string>();
 for(const line of value.split(/\r?\n/)){
  if(!line)continue;
  if(line.startsWith('ref: refs/heads/')&&line.endsWith('\tHEAD')){
   if(defaultBranch!==null)return fail('metadata-invalid');
   defaultBranch=ref(line.slice('ref: refs/heads/'.length,-'\tHEAD'.length),token);continue;
  }
  const match=line.match(/^([a-fA-F0-9]{40})\t(HEAD|refs\/(?:heads|tags)\/[^\r\n]+)$/);
  if(!match)return fail('metadata-invalid');
  const hash=commit(match[1]),name=match[2]!;
  if(name==='HEAD')continue;
  if(name.startsWith('refs/heads/')){
   const branch=ref(name.slice('refs/heads/'.length),token);
   if(branches.has(branch))return fail('metadata-invalid');
   branches.set(branch,hash);
  }else{
   const raw=name.slice('refs/tags/'.length);
   const peeled=raw.endsWith('^{}');
   const tagName=ref(peeled?raw.slice(0,-3):raw,token);
   const map=peeled?peeledTags:rawTags;
   if(map.has(tagName))return fail('metadata-invalid');
   map.set(tagName,hash);
  }
 }
 if(defaultBranch!==null&&!branches.has(defaultBranch))return fail('metadata-invalid');
 for(const tagName of peeledTags.keys())if(!rawTags.has(tagName))return fail('metadata-invalid');
 return {defaultBranch,branches:[...branches].map(([name,hash])=>({name,commit:hash})),tags:[...rawTags].map(([name,hash])=>({name,commit:peeledTags.get(name)??hash}))};
}
function redact(text:string,token:string):string{
 let value=text;
 if(token)value=value.split(token).join('[redacted]');
 return value.replace(/\b(?:ghp_|gho_|ghu_|ghs_|ghr_|github_pat_)[A-Za-z0-9_]{12,}/gi,'[redacted]')
  .replace(/\b(?:Bearer|Basic)\s+[A-Za-z0-9_.~+\/=\-]{12,}/gi,'[redacted]')
  .replace(/(https?:\/\/)[^\s/@]+:[^\s/@]+@/gi,'$1[redacted]@')
  .replace(/((?:[?&]|\b)(?:password|token|api[_-]?key|secret|authorization)\s*[:=]\s*)("[^"]+"|'[^']+'|[^\s&,]+)/gi,'$1[redacted]');
}
function cleanText(value:unknown,token:string,max:number):string{
 if(typeof value!=='string')return '';
 return redact(value,token)
  .replace(/<(?:script|style)\b[^>]*>[\s\S]*?<\/(?:script|style)\s*>/gi,'')
  .replace(/<[^>]*>/g,'')
  .replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/g,'')
  .trim().slice(0,max);
}
function ref(value:unknown,token:string):string{
 if(typeof value!=='string'||value.length===0||value.length>255||/[\u0000-\u0020\u007f-\u009f\u202a-\u202e\u2066-\u2069]/.test(value)||redact(value,token)!==value)return fail('metadata-invalid');
 return value;
}
function commit(value:unknown):string{
 if(typeof value!=='string'||value.length!==40||!shaPattern.test(value))return fail('metadata-invalid');
 return value.toLowerCase();
}
function date(value:unknown):string|null{
 if(typeof value!=='string'||!Number.isFinite(Date.parse(value)))return null;
 return new Date(value).toISOString();
}
function statusError(response:Response):never{
 if(response.status===401)return fail('authentication');
 if(response.status===429||(response.status===403&&(response.headers.get('x-ratelimit-remaining')==='0'||response.headers.has('retry-after'))))return fail('rate-limited');
 if(response.status===403)return fail('forbidden');
 if(response.status===404)return fail('repository-unavailable');
 return fail('request-failed');
}
function versionSort(a:GitHubRelease,b:GitHubRelease){
 const pa=a.tag.slice(1).split('.').map(BigInt),pb=b.tag.slice(1).split('.').map(BigInt);
 for(let i=0;i<3;i++){const x=pa[i]!,y=pb[i]!;if(x!==y)return x>y?-1:1}
 return 0;
}
function correlate(backend:GitHubRepository,frontend:GitHubRepository,approved:ReadonlySet<string>):GitHubRelease[]{
 if(backend.status!=='ready'||frontend.status!=='ready')return [];
 const published=(r:GitHubRepository)=>r.releases.filter(x=>isReleaseTag(x.tag)&&!x.draft&&!x.prerelease&&x.publishedAt);
 const backendTags=new Map(backend.tags.map(x=>[x.name,x.commit]));
 const frontendTags=new Map(frontend.tags.map(x=>[x.name,x.commit]));
 const frontendPublished=new Map(published(frontend).map(x=>[x.tag,x]));
 return published(backend).flatMap(a=>{
  const b=frontendPublished.get(a.tag),bc=backendTags.get(a.tag),fc=frontendTags.get(a.tag);
  if(!b||!bc||!fc||!a.publishedAt||!b.publishedAt)return [];
  return [{
   tag:a.tag,name:a.name||a.tag,approved:approved.has(a.tag),
   backendCommit:bc,frontendCommit:fc,publishedAt:a.publishedAt>b.publishedAt?a.publishedAt:b.publishedAt,
   notes:{backend:a.notes,frontend:b.notes},
  }];
 }).sort(versionSort);
}
// Shared GET-only REST and bounded pagination for both update and repository discovery.
export type GitHubRepositoryReadOptions={fetch?:typeof fetch;timeoutMs?:number};
type GitHubReader=ReturnType<typeof createGitHubReader>;
function createGitHubReader(token:string,options:GitHubRepositoryReadOptions={}){
 const usableToken=token.trim()===token&&!/[\x00-\x20\x7f]/.test(token);
 const get=options.fetch??globalThis.fetch;
 const timeout=options.timeoutMs??10000;
 async function api(path:string):Promise<unknown>{
  if(!usableToken)return fail('authentication');
  if(!path.startsWith('/')||path.startsWith('//')||/[\\\r\n]/.test(path))return fail('metadata-invalid');
  // Fixed HTTPS API host; refuse all redirects rather than potentially forwarding authorization.
  const url=new URL('https://api.github.com'+path);
  const headers:Record<string,string>={'Accept':'application/vnd.github+json','X-GitHub-Api-Version':'2022-11-28','User-Agent':'ContentFlow-Super-Admin'};
  if(token)headers.Authorization='Bearer '+token;
  let response:Response;
  try{response=await get(url,{method:'GET',headers,redirect:'error',signal:AbortSignal.timeout(timeout)});}
  catch{return fail('network')}
  if(!response.ok)return statusError(response);
  try{return await response.json()}catch{return fail('metadata-invalid')}
 }
 async function list<T>(path:string,map:(item:Obj)=>T,wrapper?:'installations'|'repositories'):Promise<T[]>{
  const result:T[]=[];
  let expectedTotal:number|null=null;
  // Complete pagination for ordinary repositories; fail closed on unbounded metadata.
  for(let page=1;page<=20;page++){
   const data=await api(path+'?per_page=100&page='+page);
   let items:unknown=data;
   if(wrapper){
    const envelope=obj(data);
    items=envelope[wrapper];
    if(envelope.total_count!==undefined){
     if(typeof envelope.total_count!=='number'||!Number.isSafeInteger(envelope.total_count)||envelope.total_count<0)return fail('metadata-invalid');
     if(envelope.total_count>2000)return fail('metadata-limit');
     if(expectedTotal!==null&&expectedTotal!==envelope.total_count)return fail('metadata-invalid');
     expectedTotal=envelope.total_count;
    }
   }
   if(!Array.isArray(items)||items.length>100)return fail('metadata-invalid');
   for(const value of items)result.push(map(obj(value)));
   if(expectedTotal!==null){
    if(result.length>expectedTotal)return fail('metadata-invalid');
    if(result.length===expectedTotal)return result;
    if(items.length===0)return fail('metadata-invalid');
   }else if(items.length<100)return result;
  }
  return fail('metadata-limit');
 }
 return {api,list};
}
async function readRepositoryRefs(reader:GitHubReader,path:string,token:string):Promise<{branches:GitHubRef[];tags:GitHubRef[];releases:GitHubRepositoryRelease[]}>{
 const [branches,tags,releases]=await Promise.all([
  reader.list(path+'/branches',item=>({name:ref(item.name,token),commit:commit(obj(item.commit).sha)})),
  reader.list(path+'/tags',item=>({name:ref(item.name,token),commit:commit(obj(item.commit).sha)})),
  reader.list(path+'/releases',item=>{
   if(typeof item.draft!=='boolean'||typeof item.prerelease!=='boolean')return fail('metadata-invalid');
   return {tag:ref(item.tag_name,token),name:cleanText(item.name,token,200),notes:cleanText(item.body,token,4000),publishedAt:date(item.published_at),draft:item.draft,prerelease:item.prerelease};
  }),
 ]);
 // Duplicate names make an immutable deployment selection ambiguous.
 for(const entries of [branches,tags])if(new Set(entries.map(x=>x.name)).size!==entries.length)return fail('metadata-invalid');
 const publishedNames=releases.filter(x=>!x.draft&&!x.prerelease&&x.publishedAt).map(x=>x.tag);
 if(new Set(publishedNames).size!==publishedNames.length)return fail('metadata-invalid');
 return {branches,tags,releases};
}

export type GitHubRepositorySummary={
 name:string;fullName:string;url:string;visibility:'public'|'private'|'internal';defaultBranch:string|null;
};
type GitHubError={code:GitHubReadErrorCode;message:string};
export type GitHubRepositoryList={status:'ready'|'blocked';repositories:GitHubRepositorySummary[];error?:GitHubError};
export type GitHubRepositoryDetails=Omit<GitHubRepositorySummary,'visibility'>&{
 visibility:GitHubRepositorySummary['visibility']|null;status:'ready'|'partial'|'blocked';
 branches:GitHubRef[];tags:GitHubRef[];releases:GitHubRepositoryRelease[];latestCommit:string|null;error?:GitHubError;
};
function safeError(e:unknown):GitHubError{
 const code=e instanceof ReadError?e.code:'request-failed';
 return {code,message:errors[code]};
}
function repoSummary(item:Obj,token:string):GitHubRepositorySummary{
 const fullName=ref(item.full_name,token);
 const location=parseGitHubOrigin('https://github.com/'+fullName);
 if(!location||fullName!==location.owner+'/'+location.repo)return fail('metadata-invalid');
 const name=ref(item.name,token);if(name!==location.repo)return fail('metadata-invalid');
 if(typeof item.private!=='boolean')return fail('metadata-invalid');
 const visibility=item.visibility??(item.private?'private':'public');
 if(visibility!=='public'&&visibility!=='private'&&visibility!=='internal')return fail('metadata-invalid');
 if(item.private===(visibility==='public'))return fail('metadata-invalid');
 const defaultBranch=item.default_branch==null?null:ref(item.default_branch,token);
 return {name,fullName,url:'https://github.com/'+location.owner+'/'+location.repo,visibility,defaultBranch};
}
function repoPath(location:{owner:string;repo:string}){
 return '/repos/'+encodeURIComponent(location.owner)+'/'+encodeURIComponent(location.repo);
}
function metadataMatches(summary:GitHubRepositorySummary,location:{owner:string;repo:string}):void{
 if(summary.fullName.toLowerCase()!==(location.owner+'/'+location.repo).toLowerCase())fail('metadata-invalid');
}
/**
 * Only a GitHub App user-access token whose active installations grant metadata
 * and contents read (nothing else) may enumerate repositories. No PAT fallback,
 * raw API response, installation id, credential, or write is returned to the UI.
 */
export async function listAccessibleRepositories(token:string,options:GitHubRepositoryReadOptions={}):Promise<GitHubRepositoryList>{
 try{
  if(!token)return fail('authentication');
  const reader=createGitHubReader(token,options);
  const installs=await reader.list('/user/installations',item=>{
   const id=item.id;
   if(typeof id!=='number'||!Number.isSafeInteger(id)||id<=0)return fail('metadata-invalid');
   if(item.suspended_at!==null&&item.suspended_at!==undefined)return null;
   const permissions=obj(item.permissions);
   if(permissions.metadata!=='read'||permissions.contents!=='read'||Object.keys(permissions).some(key=>key!=='metadata'&&key!=='contents'))return fail('forbidden');
   return id;
  },'installations');
  const ids=[...new Set(installs.filter((id):id is number=>id!==null))];
  if(installs.length>100)return fail('metadata-limit');
  const selected=new Map<string,GitHubRepositorySummary>();
  let observed=0;
  for(const id of ids){
   const repos=await reader.list('/user/installations/'+id+'/repositories',item=>{
    const permissions=item.permissions;
    if(!permissions||typeof permissions!=='object'||Array.isArray(permissions)||(permissions as Obj).pull!==true)return null;
    return repoSummary(item,token);
   },'repositories');
   observed+=repos.length;if(observed>2000)return fail('metadata-limit');
   for(const repo of repos){
    if(!repo)continue;
    const key=repo.fullName.toLowerCase(),old=selected.get(key);
    if(old&&JSON.stringify(old)!==JSON.stringify(repo))return fail('metadata-invalid');
    selected.set(key,repo);
   }
  }
  return {status:'ready',repositories:[...selected.values()].sort((a,b)=>a.fullName.localeCompare(b.fullName))};
 }catch(e){return {status:'blocked',repositories:[],error:safeError(e)}}
}
/**
 * Anonymous public metadata is always attempted first. For a private repository,
 * the exact canonical identity must occur in this App's validated pull-only
 * accessible repository listing before the App token is used for its metadata.
 */
export async function repositoryDetails(url:string,token='',options:GitHubRepositoryReadOptions={}):Promise<GitHubRepositoryDetails>{
 const location=parseGitHubOrigin(url);
 const base={name:location?.repo??'',fullName:location?location.owner+'/'+location.repo:'',url:location?'https://github.com/'+location.owner+'/'+location.repo:'',visibility:null,defaultBranch:null};
 const empty={branches:[] as GitHubRef[],tags:[] as GitHubRef[],releases:[] as GitHubRepositoryRelease[],latestCommit:null};
 const blocked=(e:unknown):GitHubRepositoryDetails=>({...base,...empty,status:'blocked',error:safeError(e)});
 if(!location)return blocked(new ReadError('invalid-origin'));
 const path=repoPath(location);
 let reader=createGitHubReader('',options),summary:GitHubRepositorySummary,usedToken='';
 try{
  summary=repoSummary(obj(await reader.api(path)),'');
  metadataMatches(summary,location);
  if(summary.visibility!=='public')return fail('forbidden');
 }catch(e){
  const code=safeError(e).code;
  if(!token||!['repository-unavailable','forbidden','rate-limited','authentication'].includes(code))return blocked(e);
  const listing=await listAccessibleRepositories(token,options);
  if(listing.status!=='ready')return {...base,...empty,status:'blocked',error:listing.error??safeError(new ReadError('forbidden'))};
  if(!listing.repositories.some(repo=>repo.fullName.toLowerCase()===base.fullName.toLowerCase()))return blocked(new ReadError('forbidden'));
  try{
   reader=createGitHubReader(token,options);usedToken=token;
   summary=repoSummary(obj(await reader.api(path)),token);
   metadataMatches(summary,location);
  }catch(authError){return blocked(authError)}
 }
 try{
  const refs=await readRepositoryRefs(reader,path,usedToken);
  const latestCommit=refs.branches.find(x=>x.name===summary.defaultBranch)?.commit??null;
  return {...summary,...refs,latestCommit,status:'ready'};
 }catch(e){return {...summary,...empty,status:'partial',error:safeError(e)}}
}

export async function readGitHub(masterRoot:string,options:GitHubReadOptions={}):Promise<GitHubConnection>{
 const token=options.token??process.env.CF_UPDATE_GITHUB_TOKEN??process.env.GITHUB_TOKEN??process.env.GH_TOKEN??'';
 const usableToken=token.trim()===token&&!/[\x00-\x20\x7f]/.test(token);
 const approved=new Set((options.approvedTags??(process.env.CF_UPDATE_APPROVED_TAGS??'').split(/[\s,]+/)).filter(isReleaseTag));
 const readOrigin=options.originReader??localOrigin;
 const readRemote=options.lsRemoteReader??localRemoteRefs;
 const reader=createGitHubReader(token,options);
 async function repo(kind:GitHubKind):Promise<GitHubRepository>{
  const repoPath=join(masterRoot,'blog-cms-'+kind);
  let location:{owner:string;repo:string}|null=null;
  let origin='';
  try{
   try{origin=await readOrigin(repoPath)}catch{return fail('invalid-origin')}
   location=parseGitHubOrigin(origin);if(!location)return fail('invalid-origin');
   const path='/repos/'+encodeURIComponent(location.owner)+'/'+encodeURIComponent(location.repo);
   const metadata=obj(await reader.api(path));
   const defaultBranch=ref(metadata.default_branch,token);
   const {branches,tags,releases}=await readRepositoryRefs(reader,path,token);
   return {kind,status:'ready',metadataSource:'rest',defaultBranch,branches,tags,releases};
  }catch(e){
   const code=e instanceof ReadError?e.code:'request-failed';
   // Private repositories may be readable using the existing Git helper even when
   // release metadata is unavailable via REST. This NEVER grants release approval.
   if(location&&(code==='repository-unavailable'||(!token&&['rate-limited','network','forbidden','request-failed'].includes(code)))){
    try{
     const refs=parseRemoteRefs(await readRemote(repoPath,location,origin),token);
     return {kind,status:'partial',metadataSource:'git-ls-remote',...refs,releases:[],error:{code,message:errors[code]}};
    }catch{/* no Git stderr, credential or raw process output is exposed */}
   }
   return {kind,status:'blocked',defaultBranch:null,branches:[],tags:[],releases:[],error:{code,message:errors[code]}};
  }
 }
 const repositories=await Promise.all([repo('backend'),repo('frontend')]);
 const allReady=repositories.every(x=>x.status==='ready');
 const anyAccessible=repositories.some(x=>x.status!=='blocked');
 return {status:allReady?'ready':anyAccessible?'partial':'blocked',authMode:token?'token':'anonymous',gitCredentialFallback:repositories.some(x=>x.metadataSource==='git-ls-remote'),repositories,releases:correlate(repositories[0],repositories[1],approved)};
}
