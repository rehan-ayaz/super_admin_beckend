import {execFile} from 'node:child_process';
import {promisify} from 'node:util';
import {createHash,randomUUID} from 'node:crypto';
import {mkdirSync,mkdtempSync,readFileSync,readdirSync,lstatSync,existsSync,realpathSync} from 'node:fs';
import {join,resolve,relative,sep} from 'node:path';
import {devNull} from 'node:os';
import {parseGitHubOrigin,isReleaseTag} from './github.js';
const runFile=promisify(execFile);
const sha=/^[a-f0-9]{40}$/i;
const sourceFiles={
 'blog-cms-backend':['src','package.json','package-lock.json','tsconfig.json'],
 'blog-cms-frontend':['app','lib','components','public','backend/src','backend/package.json','backend/tsconfig.json','package.json','package-lock.json','tsconfig.json','next.config.ts','next-env.d.ts','middleware.ts','eslint.config.mjs'],
} as const;
type Pair={tag:string;backendCommit:string;frontendCommit:string;approved:boolean};
type TreeEntry={path:string;oid:string;size:number};
export type StagedRelease={directory:string;checksum:string;tag:string;backendCommit:string;frontendCommit:string};
const blocked=(message:string)=>Object.assign(new Error(message),{statusCode:409});
const contained=(root:string,path:string)=>path===root||path.startsWith(root+sep);
const safeSegment=(s:string)=>/^[^<>:"\\|?*\x00-\x1f]+$/.test(s)&&s!=='.'&&s!=='..'&&!s.endsWith('.')&&!s.endsWith(' ')&&!/^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)/i.test(s)&&!['.git','node_modules','uploads','backups','.next','.local'].includes(s.toLowerCase())&&!s.toLowerCase().startsWith('.env');
const gitEnv=()=>{
 const env:NodeJS.ProcessEnv={...process.env,GIT_TERMINAL_PROMPT:'0',GCM_INTERACTIVE:'never',GIT_CONFIG_NOSYSTEM:'1',GIT_CONFIG_GLOBAL:process.platform==='win32'?'NUL':devNull,GIT_OPTIONAL_LOCKS:'0',GIT_CONFIG_COUNT:'3',GIT_CONFIG_KEY_0:'credential.helper',GIT_CONFIG_VALUE_0:'',GIT_CONFIG_KEY_1:'http.followRedirects',GIT_CONFIG_VALUE_1:'false',GIT_CONFIG_KEY_2:'protocol.file.allow',GIT_CONFIG_VALUE_2:'never'};
 for(const k of Object.keys(env))if(/^GIT_CONFIG_(?:KEY|VALUE)_\d+$/.test(k)&&!/_[012]$/.test(k))delete env[k];
 return env;
};
async function git(cwd:string,args:string[],env=gitEnv()){
 try{return (await runFile('git',['-C',cwd,...args],{env,windowsHide:true,encoding:'utf8',timeout:90000,maxBuffer:24*1024*1024})).stdout;}catch{throw blocked('Exact Git commit or archive unavailable');}
}
async function sourceRepository(repo:string,commit:string,temp:string,kind:string,tokenOverride?:string){
 try{await git(repo,['cat-file','-e',commit+'^{commit}']);return repo;}catch{/* Fetch in isolated bare repository only. */}
 const origin=parseGitHubOrigin((await git(repo,['remote','get-url','origin'])).trim());
 if(!origin)throw blocked('Repository origin is not a supported GitHub URL');
 const remote='https://github.com/'+origin.owner+'/'+origin.repo+'.git';
 const bare=join(temp,kind+'.git');mkdirSync(bare);await git(bare,['init','--bare']);
 const secret=tokenOverride??(process.env.CF_UPDATE_GITHUB_TOKEN||process.env.GITHUB_TOKEN||process.env.GH_TOKEN);
 const env=gitEnv();
 if(secret){if(/[\r\n]/.test(secret))throw blocked('Invalid GitHub credential configuration');env.GIT_CONFIG_COUNT='4';env.GIT_CONFIG_KEY_3='http.https://github.com/.extraheader';env.GIT_CONFIG_VALUE_3='Authorization: Bearer '+secret;}
 await git(bare,['fetch','--no-tags','--depth=1',remote,commit],env);
 await git(bare,['cat-file','-e',commit+'^{commit}']);return bare;
}
export function templateHash(path:string){
 const hash=createHash('sha256');
 function visit(dir:string){for(const e of readdirSync(dir,{withFileTypes:true}).sort((a,b)=>a.name.localeCompare(b.name))){
  if(e.isSymbolicLink()||e.name==='node_modules')continue;
  const x=join(dir,e.name);if(e.isDirectory())visit(x);else if(e.isFile()){hash.update(relative(path,x));hash.update(readFileSync(x));}
 }}visit(path);return hash.digest('hex');
}
function treeMap(path:string){
 const map=new Map<string,string>();
 function visit(dir:string){for(const e of readdirSync(dir,{withFileTypes:true})){
  if(e.name==='node_modules')continue;
  const x=join(dir,e.name);if(e.isSymbolicLink())throw blocked('Unsupported link in pinned source');
  if(e.isDirectory())visit(x);else if(e.isFile())map.set(relative(path,x).split(sep).join('/'),createHash('sha256').update(readFileSync(x)).digest('hex'));
 }}visit(path);return map;
}
export function codeOnlyCompatibility(current:string,candidate:string,expectedHash:string){
 const reasons:string[]=[];
 if(!existsSync(current))return {compatible:false,reasons:['Pinned source snapshot is missing'],changedFiles:0};
 if(!/^[a-f0-9]{64}$/i.test(expectedHash)||templateHash(current)!==expectedHash)return {compatible:false,reasons:['Pinned snapshot checksum mismatch'],changedFiles:0};
 const old=treeMap(current),next=treeMap(candidate);
 const changes=[...new Set([...old.keys(),...next.keys()])].filter(p=>old.get(p)!==next.get(p));
 const isCode=(p:string)=>/^(?:blog-cms-backend\/src\/|blog-cms-frontend\/(?:app|lib|components|public|backend\/src)\/)/.test(p)
   &&!/(?:^|[\/_.-])(?:migration|migrations|schema|seed|config|database|auth|security|crypto|identity)(?:[\/_.-]|$)/i.test(p)
   &&/\.(?:ts|tsx|js|jsx|css|scss|svg|png|jpe?g|webp|woff2?|ico|md|txt)$/i.test(p);
 if(changes.some(p=>!isCode(p)))reasons.push('Dependency locks, database schema, configuration, security or unsupported changes require separate compatibility verification');
 if(!changes.length)reasons.push('Candidate matches the pinned source; nothing to install');
 return {compatible:reasons.length===0,reasons,changedFiles:changes.length};
}
async function archive(repo:string,commit:string,entries:readonly string[],out:string,temp:string,kind:string){
 const raw=await git(repo,['ls-tree','-r','-l','-z','--full-tree',commit,'--',...entries]);
 const tree:TreeEntry[]=[];const used=new Set<string>();let bytes=0;
 for(const line of raw.split('\0').filter(Boolean)){
  const m=line.match(/^(\d+) blob ([a-f0-9]{40})\s+(\d+)\t([^\r\n]+)$/i);
  if(!m||!m[1]||!m[2]||!m[3]||!m[4]||!['100644','100755'].includes(m[1]))throw blocked('Release contains unsupported linked or special git entries');
  const path=m[4],segments=path.split('/');
  if(segments.some(s=>!safeSegment(s))||used.has(path.toLowerCase())||!entries.some(e=>path===e||path.startsWith(e+'/')))throw blocked('Release contains unsupported or ambiguous archive paths');
  used.add(path.toLowerCase());bytes+=Number(m[3]);if(bytes>300_000_000||tree.length>=10000)throw blocked('Release archive exceeds local safety limit');
  tree.push({path,oid:m[2],size:Number(m[3])});
 }
 if(!tree.length||!entries.every(e=>tree.some(t=>t.path===e||t.path.startsWith(e+'/'))))throw blocked('Release is missing required template source files');
 const tar=join(temp,kind+'-'+randomUUID()+'.tar');await git(repo,['archive','--format=tar','--output='+tar,commit,'--',...entries]);
 mkdirSync(out);
 try{await runFile('tar',['-xf',tar,'-C',out],{windowsHide:true,timeout:90000,maxBuffer:1024*1024});}catch{throw blocked('Release archive extraction failed');}
 const root=realpathSync(out),found=treeMap(out);
 if(found.size!==tree.length)throw blocked('Extracted release tree does not match Git commit');
 for(const entry of tree){
  const file=resolve(out,...entry.path.split('/'));
  if(!contained(root,realpathSync(file))||lstatSync(file).isSymbolicLink()||!lstatSync(file).isFile())throw blocked('Extracted release path is not isolated');
  const data=readFileSync(file),oid=createHash('sha1').update('blob '+data.length+'\0').update(data).digest('hex');
  if(data.length!==entry.size||oid!==entry.oid)throw blocked('Extracted content does not match exact Git blob');
 }
}
export async function stageRelease(masterRoot:string,artifactRoot:string,release:Pair,options:{token?:string}={}):Promise<StagedRelease>{
 if(!release.approved||!isReleaseTag(release.tag)||!sha.test(release.backendCommit)||!sha.test(release.frontendCommit))throw blocked('Release is not approved and pinned to both immutable commits');
 const root=resolve(artifactRoot);mkdirSync(root,{recursive:true});const temp=mkdtempSync(join(root,'candidate-')),dir=join(temp,'template');mkdirSync(dir);
 for(const [folder,entries] of Object.entries(sourceFiles)){
  const repo=resolve(masterRoot,folder),commit=folder==='blog-cms-backend'?release.backendCommit:release.frontendCommit;
  if(!contained(resolve(masterRoot),repo)||!existsSync(repo))throw blocked('Master source repository unavailable');
  const src=await sourceRepository(repo,commit,temp,folder,options.token);await archive(src,commit,entries,join(dir,folder),temp,folder);
 }
 return {directory:dir,checksum:templateHash(dir),tag:release.tag,backendCommit:release.backendCommit,frontendCommit:release.frontendCommit};
}