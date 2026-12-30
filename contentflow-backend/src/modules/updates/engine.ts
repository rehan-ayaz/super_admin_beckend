import {createHash,randomUUID} from 'node:crypto';
import {closeSync,constants,copyFileSync,existsSync,fsyncSync,fstatSync,lstatSync,mkdirSync,openSync,readFileSync,readSync,readdirSync,realpathSync,renameSync,rmdirSync,unlinkSync,writeFileSync} from 'node:fs';
import {dirname,isAbsolute,join,relative,resolve,sep} from 'node:path';

export type CommitPair={backend:string;frontend:string};
/** Supplied by an upstream, authenticated approval workflow after pinning BOTH repositories. */
export type ReleaseArtifact={commits:CommitPair;treeDigest:string;root:string};
export type ApprovedCodeUpdate={approvalId:string;operationId:string;siteId:string;expectedBaseTreeDigest:string;release:ReleaseArtifact};
export type Evidence={siteId:string;commits:CommitPair;codeRoot:string;protectedStateDigest:string};
export type Baseline={commits:CommitPair;treeDigest:string;protectedStateDigest:string};
export type RestoreProof={siteId:string;treeDigest:string;protectedStateDigest:string;verifiedRestore:boolean};

export interface UpdateLease {
 readonly siteId:string;
 readonly siteRoot:string;
 /** The adapter owns an exclusive site-specific lease and quiesces all durable writes. */
 readonly isolated:true;
 readonly writesQuiesced:true;
 inspect():Promise<Evidence>;
 /** Include code, database/content, owner identity and site-specific settings, not merely a code zip. */
 backup(backupRoot:string):Promise<void>;
 /** Restore to a separate disposable target and validate code, data and identity. */
 verifyBackup(backupRoot:string,baseline:Baseline):Promise<RestoreProof>;
 /** Build from candidate, with ALL outputs/dependencies outside its source tree. Never modify the live runtime. */
 build(candidateRoot:string,outputRoot:string):Promise<void>;
 /** Activate only this site's built code; do not run schema migrations, reconfigure data, or bootstrap accounts. */
 activate(candidateRoot:string,outputRoot:string,commits:CommitPair):Promise<void>;
 /** Must verify the running instance, not simply a registry label or a process listing. */
 health():Promise<boolean>;
 restore(backupRoot:string,baseline:Baseline):Promise<void>;
 release():Promise<void>;
}
export interface UpdateRuntime {
 /** No actual CMS adapter has been validated yet. Managed targets are deliberately blocked. */
 readonly kind:'disposable-fixture'|'managed-site';
 /** Recover mode must independently verify the prior controller is no longer active. */
 acquire(siteId:string,operationId:string,mode:'update'|'recover'):Promise<UpdateLease>;
}
export type EngineOptions={disposableRoot:string;workRoot:string;signal?:AbortSignal};
export type UpdateStatus='completed'|'blocked'|'rolled_back'|'recovery_required';
export type UpdateResult={siteId:string;operationId:string;status:UpdateStatus;reason?:string;changedFiles?:number};

type Phase='preparing'|'building'|'activating'|'verifying'|'rolling_back'|'completed'|'blocked'|'rolled_back'|'recovery_required';
type Journal={
 format:1;siteId:string;operationId:string;approvalId:string;commits:CommitPair;
 releaseDigest:string;expectedBaseTreeDigest:string;phase:Phase;baseline?:Baseline;
 backupDigest?:string;changedFiles?:number;reason?:string;
};
type Entry={path:string;bytes:number;sha256:string};
type Manifest={entries:Entry[];digest:string};
type Paths={fixtureRoot:string;workRoot:string;jobRoot:string;lockRoot:string};
const MAX_FILES=25000,MAX_CODE_BYTES=512*1024*1024,MAX_BACKUP_BYTES=32*1024*1024*1024;
const hex64=/^[a-f0-9]{64}$/,commit=/^(?:[a-f0-9]{40}|[a-f0-9]{64})$/;
const safeId=/^[a-zA-Z0-9][a-zA-Z0-9_-]{0,79}$/;
class Gate extends Error{constructor(readonly reason:string){super(reason);}}
function requireGate(condition:unknown,reason:string):asserts condition{if(!condition)throw new Gate(reason);}
function pairValid(value:unknown):value is CommitPair{
 if(!value||typeof value!=='object')return false;
 const p=value as Partial<CommitPair>;return typeof p.backend==='string'&&typeof p.frontend==='string'&&commit.test(p.backend)&&commit.test(p.frontend);
}
function pairEqual(a:CommitPair,b:CommitPair){return a.backend===b.backend&&a.frontend===b.frontend;}
function idValid(value:unknown):value is string{
 return typeof value==='string'&&safeId.test(value)&&!/^(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])$/i.test(value);
}
function idPath(path:string){return process.platform==='win32'?resolve(path).toLowerCase():resolve(path);}
function inside(parent:string,child:string,strict=true){const a=idPath(parent),b=idPath(child);return (!strict&&a===b)||b.startsWith(a+sep);}
function overlap(a:string,b:string){return inside(a,b,false)||inside(b,a,false);}
function noManaged(path:string){return !resolve(path).split(/[\\/]/).some(part=>part.toLowerCase()==='provisioned-sites');}
function directory(path:string){
 const info=lstatSync(path);requireGate(info.isDirectory()&&!info.isSymbolicLink(),'UNSAFE_DIRECTORY');
 return realpathSync(path);
}
function childDir(parent:string,name:string,exclusive=false){
 requireGate(idValid(name),'UNSAFE_DIRECTORY');const path=join(parent,name);
 if(exclusive)mkdirSync(path);else if(!existsSync(path))mkdirSync(path);
 const real=directory(path);requireGate(inside(parent,real),'UNSAFE_DIRECTORY');return real;
}
function pathPartValid(name:string){
 return name!=='.'&&name!=='..'&&!/[\\/:*?"<>|\u0000-\u001f]/.test(name)&&!/[ .]$/.test(name)&&!/^(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\.|$)/i.test(name);
}
function blockedSourcePart(name:string){
 const s=name.toLowerCase();
 return s.startsWith('.env')||['.git','node_modules','.next','dist','build','.local','uploads','backups','credentials','secrets','media'].includes(s)||/^(?:credentials|secrets)\./.test(s);
}
function fileDigest(path:string,expectedBytes:number){
 const fd=openSync(path,constants.O_RDONLY);
 try{
  const before=fstatSync(fd);requireGate(before.isFile()&&before.nlink===1&&before.size===expectedBytes,'UNSAFE_FILE');
  const h=createHash('sha256'),chunk=Buffer.allocUnsafe(64*1024);let bytes=0;
  while(true){const n=readSync(fd,chunk,0,chunk.length,null);if(!n)break;bytes+=n;requireGate(bytes<=expectedBytes,'TREE_CHANGED');h.update(chunk.subarray(0,n));}
  const after=fstatSync(fd);requireGate(bytes===expectedBytes&&after.size===before.size&&after.mtimeMs===before.mtimeMs,'TREE_CHANGED');
  return h.digest('hex');
 }finally{closeSync(fd);}
}
function manifest(root:string,source:boolean):Manifest{
 const real=directory(root),entries:Entry[]=[],seen=new Set<string>();let total=0,count=0;
 function walk(dir:string){
  for(const entry of readdirSync(dir,{withFileTypes:true})){
   requireGate(pathPartValid(entry.name)&&(!source||!blockedSourcePart(entry.name)),'UNSAFE_TREE_ENTRY');
   const path=join(dir,entry.name),rel=relative(real,path).split(sep).join('/'),key=rel.toLowerCase();
   requireGate(!seen.has(key),'AMBIGUOUS_TREE_PATH');seen.add(key);
   requireGate(++count<=MAX_FILES,'TREE_LIMIT');
   const info=lstatSync(path);requireGate(!info.isSymbolicLink(),'UNSAFE_TREE_ENTRY');
   if(info.isDirectory())walk(path);
   else{
    requireGate(info.isFile()&&info.nlink===1,'UNSAFE_TREE_ENTRY');
    total+=info.size;requireGate(total<=(source?MAX_CODE_BYTES:MAX_BACKUP_BYTES),'TREE_LIMIT');
    entries.push({path:rel,bytes:info.size,sha256:fileDigest(path,info.size)});
   }
  }
 }
 walk(real);requireGate(entries.length>0,'EMPTY_TREE');entries.sort((a,b)=>a.path<b.path?-1:a.path>b.path?1:0);
 const h=createHash('sha256');for(const entry of entries)h.update(JSON.stringify([entry.path,entry.bytes,entry.sha256])+'\n');
 return {entries,digest:h.digest('hex')};
}
/** Canonical SHA-256 over sorted file paths, byte lengths and content SHA-256 (not a Git object hash). */
export function hashReleaseTree(root:string){return manifest(root,true).digest;}
function allowedCode(path:string){
 const lower=path.toLowerCase(),parts=lower.split('/');
 // Conservative code-only policy: no configuration, lockfiles, DB/schema migrations,
 // secrets, scripts, dependencies, public/site-specific assets or non-code files.
 if(parts.some(p=>p.startsWith('.')||/^(?:db|database|migrations?|schemas?|seeds?|scripts?|config|configs|environment|env|settings|assets|public|uploads|media|secrets|credentials)(?:[._-]|$)/.test(p)))return false;
 if(!/^(?:src\/|blog-cms-backend\/src\/|blog-cms-frontend\/(?:app|lib|components|backend\/src)\/)/.test(lower))return false;
 return /\.(?:ts|tsx|js|jsx|mjs|cjs|css|scss)$/.test(lower)&&!/(?:^|\/)(?:package(?:-lock)?|[^/]*[._-]config|next-env|[^/]*[._-]schema|[^/]*[._-]migration|[^/]*[._-]seed)\./.test(lower);
}
function changes(base:Manifest,next:Manifest){
 const old=new Map(base.entries.map(e=>[e.path,e])),fresh=new Map(next.entries.map(e=>[e.path,e]));
 const changed=[...new Set([...old.keys(),...fresh.keys()])].filter(path=>old.get(path)?.sha256!==fresh.get(path)?.sha256||old.get(path)?.bytes!==fresh.get(path)?.bytes);
 requireGate(changed.length>0,'NO_CODE_CHANGES');requireGate(changed.every(allowedCode),'UNSAFE_NON_CODE_CHANGE');return changed.length;
}
function copyVerified(source:string,target:string,record:Manifest){
 for(const entry of record.entries){
  const parts=entry.path.split('/'),from=join(source,...parts),to=join(target,...parts);
  requireGate(inside(source,from)&&inside(target,to),'UNSAFE_TREE_ENTRY');
  mkdirSync(dirname(to),{recursive:true});copyFileSync(from,to,constants.COPYFILE_EXCL);
 }
 requireGate(manifest(source,true).digest===record.digest&&manifest(target,true).digest===record.digest,'ARTIFACT_CHANGED');
}
function roots(options:EngineOptions){
 requireGate(isAbsolute(options.disposableRoot)&&isAbsolute(options.workRoot),'INVALID_WORKSPACE');
 const fixtureRoot=directory(options.disposableRoot);
 requireGate(noManaged(fixtureRoot)&&inside(fixtureRoot,options.workRoot),'MANAGED_TARGET_BLOCKED');
 const rel=relative(fixtureRoot,resolve(options.workRoot)),parts=rel.split(sep);
 let workRoot=fixtureRoot;for(const part of parts)workRoot=childDir(workRoot,part);
 requireGate(noManaged(workRoot)&&inside(fixtureRoot,workRoot),'INVALID_WORKSPACE');
 return {fixtureRoot,workRoot};
}
function operationPaths(options:EngineOptions,siteId:string,operationId:string,recover:boolean):Paths{
 requireGate(idValid(siteId)&&idValid(operationId),'INVALID_OPERATION');
 const {fixtureRoot,workRoot}=roots(options),jobs=childDir(workRoot,'jobs'),siteJobs=childDir(jobs,siteId);
 const jobPath=join(siteJobs,operationId),lockPath=join(workRoot,siteId+'_lock');
 if(recover){
  const lockRoot=directory(lockPath),jobRoot=directory(jobPath);
  requireGate(inside(workRoot,lockRoot)&&inside(siteJobs,jobRoot),'INVALID_WORKSPACE');
  const owner=JSON.parse(readFileSync(join(lockRoot,'owner.json'),'utf8')) as {operationId?:unknown};
  requireGate(owner.operationId===operationId,'SITE_BUSY');return {fixtureRoot,workRoot,jobRoot,lockRoot};
 }
 requireGate(!existsSync(jobPath),'DUPLICATE_OPERATION');
 let lockRoot:string;try{lockRoot=childDir(workRoot,siteId+'_lock',true);}catch{throw new Gate('SITE_BUSY');}
 try{
  writeFileSync(join(lockRoot,'owner.json'),JSON.stringify({operationId}),{flag:'wx'});
  const jobRoot=childDir(siteJobs,operationId,true);
  return {fixtureRoot,workRoot,jobRoot,lockRoot};
 }catch{
  // A partially established lock must not be silently removed: fail closed for operator reconciliation.
  throw new Gate('LOCK_INITIALIZATION_FAILED');
 }
}
function unlock(paths:Paths,operationId:string){
 const owner=JSON.parse(readFileSync(join(paths.lockRoot,'owner.json'),'utf8')) as {operationId?:unknown};
 requireGate(owner.operationId===operationId,'SITE_BUSY');unlinkSync(join(paths.lockRoot,'owner.json'));rmdirSync(paths.lockRoot);
}
function save(paths:Paths,journal:Journal,phase:Phase,reason?:string){
 journal.phase=phase;journal.reason=reason;
 const file=join(paths.jobRoot,'journal.json'),tmp=join(paths.jobRoot,'journal_'+randomUUID()+'.tmp');
 const fd=openSync(tmp,'wx');try{writeFileSync(fd,JSON.stringify(journal));fsyncSync(fd);}finally{closeSync(fd);}
 renameSync(tmp,file);
}
function validBaseline(value:unknown):value is Baseline{
 if(!value||typeof value!=='object')return false;
 const b=value as Partial<Baseline>;return pairValid(b.commits)&&typeof b.treeDigest==='string'&&hex64.test(b.treeDigest)&&typeof b.protectedStateDigest==='string'&&hex64.test(b.protectedStateDigest);
}
function readJournal(paths:Paths,siteId:string,operationId:string):Journal{
 const file=join(paths.jobRoot,'journal.json'),info=lstatSync(file);requireGate(info.isFile()&&!info.isSymbolicLink()&&info.size<=16384,'INVALID_JOURNAL');
 const j=JSON.parse(readFileSync(file,'utf8')) as Journal;
 requireGate(j.format===1&&j.siteId===siteId&&j.operationId===operationId&&idValid(j.approvalId)&&pairValid(j.commits)&&hex64.test(j.releaseDigest)&&hex64.test(j.expectedBaseTreeDigest),'INVALID_JOURNAL');
 requireGate(validBaseline(j.baseline)&&j.baseline.treeDigest===j.expectedBaseTreeDigest&&typeof j.backupDigest==='string'&&hex64.test(j.backupDigest),'RECOVERY_PROOF_MISSING');
 requireGate(['building','activating','verifying','rolling_back','recovery_required'].includes(j.phase),'RECOVERY_NOT_ALLOWED');
 return j;
}
async function inspect(lease:UpdateLease,paths:Paths,siteId:string):Promise<Baseline>{
 requireGate(lease.siteId===siteId&&lease.isolated===true&&lease.writesQuiesced===true,'ISOLATION_UNVERIFIED');
 const siteRoot=directory(lease.siteRoot);
 requireGate(noManaged(siteRoot)&&inside(paths.fixtureRoot,siteRoot)&&!overlap(siteRoot,paths.workRoot),'ISOLATION_UNVERIFIED');
 const p=await lease.inspect();requireGate(p.siteId===siteId&&pairValid(p.commits)&&hex64.test(p.protectedStateDigest),'ISOLATION_UNVERIFIED');
 const code=directory(p.codeRoot);requireGate(inside(siteRoot,code),'ISOLATION_UNVERIFIED');
 return {commits:p.commits,treeDigest:manifest(code,true).digest,protectedStateDigest:p.protectedStateDigest};
}
function baselineEqual(a:Baseline,b:Baseline){return pairEqual(a.commits,b.commits)&&a.treeDigest===b.treeDigest&&a.protectedStateDigest===b.protectedStateDigest;}
async function backupProof(lease:UpdateLease,root:string,baseline:Baseline,digest:string){
 requireGate(manifest(root,false).digest===digest,'BACKUP_INTEGRITY_FAILED');
 const proof=await lease.verifyBackup(root,baseline);
 requireGate(proof.siteId===lease.siteId&&proof.verifiedRestore===true&&proof.treeDigest===baseline.treeDigest&&proof.protectedStateDigest===baseline.protectedStateDigest,'BACKUP_RESTORE_UNVERIFIED');
 requireGate(manifest(root,false).digest===digest,'BACKUP_INTEGRITY_FAILED');
}
async function rollback(lease:UpdateLease,paths:Paths,j:Journal,reason:string){
 requireGate(validBaseline(j.baseline)&&typeof j.backupDigest==='string'&&hex64.test(j.backupDigest),'RECOVERY_PROOF_MISSING');
 save(paths,j,'rolling_back',reason);const backup=directory(join(paths.jobRoot,'backup'));
 requireGate(inside(paths.jobRoot,backup),'BACKUP_INTEGRITY_FAILED');
 await backupProof(lease,backup,j.baseline,j.backupDigest);
 await lease.restore(backup,j.baseline);
 requireGate(await lease.health()&&baselineEqual(await inspect(lease,paths,j.siteId),j.baseline),'ROLLBACK_VERIFICATION_FAILED');
 requireGate(manifest(backup,false).digest===j.backupDigest,'BACKUP_INTEGRITY_FAILED');
 save(paths,j,'rolled_back',reason);
}
function reason(error:unknown,fallback:string){return error instanceof Gate?error.reason:fallback;}
function checkAbort(signal?:AbortSignal){if(signal?.aborted)throw new Gate('INTERRUPTED');}
function result(siteId:string,operationId:string,status:UpdateStatus,why?:string,changedFiles?:number):UpdateResult{
 return {siteId,operationId,status,...(why?{reason:why}:{}),...(changedFiles!==undefined?{changedFiles}:{})};
}
/**
 * The caller must supply the exact stored user approval and pinned artifact digests, not
 * a branch name or an arbitrary checkout. No real CMS adapter is currently approved;
 * this engine deliberately accepts disposable runtime targets only. Updating production,
 * dependencies, configuration, migrations and the live managed runtime remain blocked.
 */
export async function runControlledUpdate(request:ApprovedCodeUpdate,runtime:UpdateRuntime,options:EngineOptions):Promise<UpdateResult>{
 const {siteId,operationId}=request;
 if(runtime.kind!=='disposable-fixture')return result(siteId,operationId,'blocked','MANAGED_ADAPTER_UNVALIDATED');
 if(!idValid(request.approvalId)||!idValid(siteId)||!idValid(operationId)||!pairValid(request.release.commits)||!hex64.test(request.expectedBaseTreeDigest)||!hex64.test(request.release.treeDigest)||!isAbsolute(request.release.root))return result(siteId,operationId,'blocked','INVALID_APPROVAL');
 let paths:Paths;try{paths=operationPaths(options,siteId,operationId,false);}catch(error){return result(siteId,operationId,'blocked',reason(error,'INVALID_WORKSPACE'));}
 const j:Journal={format:1,siteId,operationId,approvalId:request.approvalId,commits:{...request.release.commits},releaseDigest:request.release.treeDigest,expectedBaseTreeDigest:request.expectedBaseTreeDigest,phase:'preparing'};
 let lease:UpdateLease|undefined,verifiedBackup=false,baselineHealthy=false,terminal=false,out:UpdateResult;
 let fallback='PREFLIGHT_FAILED';
 try{
  save(paths,j,'preparing');checkAbort(options.signal);
  const releaseRoot=directory(request.release.root);
  requireGate(inside(paths.fixtureRoot,releaseRoot)&&!overlap(paths.workRoot,releaseRoot),'INVALID_ARTIFACT_ROOT');
  const source=manifest(releaseRoot,true);
  requireGate(source.digest===request.release.treeDigest,'ARTIFACT_MISMATCH');
  lease=await runtime.acquire(siteId,operationId,'update');
  const baseline=await inspect(lease,paths,siteId);j.baseline=baseline;
  requireGate(!overlap(directory(lease.siteRoot),releaseRoot),'ISOLATION_UNVERIFIED');
  requireGate(baseline.treeDigest===request.expectedBaseTreeDigest,'BASELINE_MISMATCH');
  baselineHealthy=await lease.health();requireGate(baselineHealthy,'BASELINE_HEALTH_FAILED');
  const state=await lease.inspect();requireGate(state.siteId===siteId&&inside(directory(lease.siteRoot),directory(state.codeRoot)),'ISOLATION_UNVERIFIED');
  const base=manifest(state.codeRoot,true);requireGate(base.digest===baseline.treeDigest,'BASELINE_MISMATCH');
  j.changedFiles=changes(base,source);
  const candidate=childDir(paths.jobRoot,'candidate',true),output=childDir(paths.jobRoot,'output',true);
  copyVerified(releaseRoot,candidate,source);
  checkAbort(options.signal);
  fallback='BACKUP_FAILED';const backup=childDir(paths.jobRoot,'backup',true);
  await lease.backup(backup);const backupDigest=manifest(backup,false).digest;
  await backupProof(lease,backup,baseline,backupDigest);

  j.backupDigest=backupDigest;
  verifiedBackup=true;save(paths,j,'building');
  requireGate(await lease.health()&&baselineEqual(await inspect(lease,paths,siteId),baseline),'BASELINE_CHANGED_DURING_BACKUP');checkAbort(options.signal);
  fallback='BUILD_FAILED';await lease.build(candidate,output);
  requireGate(manifest(candidate,true).digest===source.digest&&manifest(releaseRoot,true).digest===source.digest,'ARTIFACT_CHANGED');
  requireGate(baselineEqual(await inspect(lease,paths,siteId),baseline)&&await lease.health(),'LIVE_CHANGED_DURING_BUILD');
  checkAbort(options.signal);
  save(paths,j,'activating');fallback='ACTIVATION_FAILED';
  await lease.activate(candidate,output,j.commits);checkAbort(options.signal);
  save(paths,j,'verifying');fallback='HEALTH_FAILED';
  requireGate(await lease.health(),'HEALTH_FAILED');
  const actual=await inspect(lease,paths,siteId);
  requireGate(actual.treeDigest===source.digest&&pairEqual(actual.commits,j.commits),'INSTALLED_RELEASE_MISMATCH');
  requireGate(actual.protectedStateDigest===baseline.protectedStateDigest,'PROTECTED_DATA_CHANGED');
  requireGate(manifest(backup,false).digest===backupDigest,'BACKUP_INTEGRITY_FAILED');
  checkAbort(options.signal);save(paths,j,'completed');terminal=true;out=result(siteId,operationId,'completed',undefined,j.changedFiles);
 }catch(error){
  const why=reason(error,fallback);
  if(verifiedBackup&&lease){
   try{await rollback(lease,paths,j,why);terminal=true;out=result(siteId,operationId,'rolled_back',why,j.changedFiles);}
   catch{try{save(paths,j,'recovery_required','ROLLBACK_UNVERIFIED');}catch{/* Keep lock for recovery. */}out=result(siteId,operationId,'recovery_required','ROLLBACK_UNVERIFIED',j.changedFiles);}
  }else{
   // Before a verified backup, activation is forbidden. If an adapter nevertheless
   // changed the installed state during preparation, retain the lock and fail closed.
   let preserved=!lease||!!j.baseline;
   if(lease&&j.baseline){try{preserved=(!baselineHealthy||await lease.health())&&baselineEqual(await inspect(lease,paths,siteId),j.baseline);}catch{preserved=false;}}
   if(!preserved){try{save(paths,j,'recovery_required',why);}catch{}out=result(siteId,operationId,'recovery_required',why);}
   else{try{save(paths,j,'blocked',why);terminal=true;out=result(siteId,operationId,'blocked',why);}catch{out=result(siteId,operationId,'recovery_required','JOURNAL_FAILED');}}
  }
 }
 try{await lease?.release();}catch{terminal=false;try{save(paths,j,'recovery_required','LEASE_RELEASE_FAILED');}catch{}out=result(siteId,operationId,'recovery_required','LEASE_RELEASE_FAILED');}
 if(terminal){try{unlock(paths,operationId);}catch{out=result(siteId,operationId,'recovery_required','LOCK_RELEASE_FAILED',j.changedFiles);}}
 return out!;
}
/** Explicit interrupted-job recovery. Keeps the durable lock when restoration cannot be verified. */
export async function recoverControlledUpdate(siteId:string,operationId:string,runtime:UpdateRuntime,options:EngineOptions):Promise<UpdateResult>{
 if(runtime.kind!=='disposable-fixture')return result(siteId,operationId,'blocked','MANAGED_ADAPTER_UNVALIDATED');
 let paths:Paths,j:Journal;
 try{paths=operationPaths(options,siteId,operationId,true);j=readJournal(paths,siteId,operationId);}catch(error){return result(siteId,operationId,'recovery_required',reason(error,'RECOVERY_PROOF_MISSING'));}
 let lease:UpdateLease|undefined,restored=false;
 try{
  try{lease=await runtime.acquire(siteId,operationId,'recover');}catch{return result(siteId,operationId,'recovery_required','SITE_BUSY');}
  // Validate this lease's own root/identity before any backup restoration.
  await inspect(lease,paths,siteId);
  await rollback(lease,paths,j,'INTERRUPTED');restored=true;
 }catch{try{save(paths,j,'recovery_required','ROLLBACK_UNVERIFIED');}catch{}}
 try{await lease?.release();}catch{restored=false;try{save(paths,j,'recovery_required','LEASE_RELEASE_FAILED');}catch{}}
 if(restored){try{unlock(paths,operationId);return result(siteId,operationId,'rolled_back','INTERRUPTED',j.changedFiles);}catch{}}
 return result(siteId,operationId,'recovery_required','ROLLBACK_UNVERIFIED',j.changedFiles);
}
