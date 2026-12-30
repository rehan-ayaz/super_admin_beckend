import { randomUUID, createHash } from 'node:crypto';
import { spawn } from 'node:child_process';

import { mkdirSync, existsSync, readFileSync, writeFileSync, appendFileSync, cpSync, symlinkSync, renameSync, readdirSync, lstatSync } from 'node:fs';
import { join, resolve, relative } from 'node:path';
import { createServer } from 'node:net';
import http from 'node:http';
import pg from 'pg';
import { Registry, now } from '../../database/connection.js';
import {verifyMasterPassword} from '../../security/crypto.js';


const steps = ['validation','template','registry','database','schema','owner','defaults','initialize','preview','testing','verification'] as const;
type Step = typeof steps[number];
type Row = Record<string, unknown>;
type Site = {id:string;origin:string;api:number;pg:number;redis:number;name:string;color:string;topic:string;title:string;email:string;demo:boolean;ownerName?:string;administratorUsername?:string};
const fail = (message:string,statusCode=409)=>Object.assign(new Error(message),{statusCode});
const pause = (ms:number)=>new Promise(resolve=>setTimeout(resolve,ms));
const project = resolve('..');
const adapter = join(project,'master-adapter');
const runtime = join(project,'.local','provisioned-sites');
const validId = (id:string)=>/^s[a-f0-9]{24}$/.test(id);
const sourceFiles = {'blog-cms-backend':['src','package.json','package-lock.json','tsconfig.json'], 'blog-cms-frontend':['app','lib','components','public','backend/src','backend/package.json','backend/tsconfig.json','package.json','package-lock.json','tsconfig.json','next.config.ts','next-env.d.ts','middleware.ts','eslint.config.mjs']} as const;
function safeCopy(source:string,target:string){cpSync(source,target,{recursive:true,filter:p=>!lstatSync(p).isSymbolicLink()&&!p.split(/[\\/]/).some(n=>n.startsWith('.env')||['uploads','backups','.git','.next','node_modules','.local'].includes(n))});}
function hashTree(dir:string){const h=createHash('sha256');function visit(p:string){for(const e of readdirSync(p,{withFileTypes:true}).sort((a,b)=>a.name.localeCompare(b.name))){if(e.isSymbolicLink()||e.name==='node_modules')continue;const x=join(p,e.name);if(e.isDirectory())visit(x);else if(e.isFile()){h.update(relative(dir,x));h.update(readFileSync(x));}}}visit(dir);return h.digest('hex');}
async function portFree(port:number){return new Promise<boolean>(done=>{const s=createServer();s.once('error',()=>done(false));s.listen(port,'127.0.0.1',()=>s.close(()=>done(true)));});}
async function response(site:Site,path:string,options:{port?:number;host?:string;method?:string;body?:unknown;cookie?:string;origin?:string}={}) {
 const body=options.body===undefined?undefined:JSON.stringify(options.body);
 return new Promise<{status:number;body:string;cookies:string[];location:string|null;robotsTag:string}>((done,reject)=>{
  const req=http.request({hostname:'127.0.0.1',port:options.port??Number(new URL(site.origin).port),path,method:options.method??'GET',headers:{host:options.host??new URL(site.origin).host,...(options.cookie?{cookie:options.cookie}:{}),...(options.origin?{origin:options.origin}:{}),...(body?{'content-type':'application/json','content-length':Buffer.byteLength(body)}:{})}},res=>{let text='';res.setEncoding('utf8');res.on('data',chunk=>{text+=chunk;if(text.length>5_000_000)req.destroy(Error('Response limit'));});res.once('end',()=>{const locations=res.headersDistinct.location??[];done({status:res.statusCode??0,body:text,cookies:res.headers['set-cookie']??[],location:locations.length===1?locations[0]??null:null,robotsTag:(res.headersDistinct['x-robots-tag']??[]).join(',')});});});
  req.setTimeout(15000,()=>req.destroy(Error('Response timeout')));req.once('error',reject);req.end(body);
 });
}
type AdminPreviewResponse={status:number;location?:string|null;robotsTag?:string};
const loginRoutes=new Set(['/admin/login','/cf-panel']);
const loginRedirects=new Set([301,302,303,307,308]);
/**
 * Master moved the real login to /cf-panel, while pinned legacy versions may
 * serve /admin/login directly. Only follow bounded GETs of these exact paths
 * on the verified loopback origin. Never fetch a redirect-selected host.
 */
export async function verifyAdminLoginPage(origin:string,get:(path:string)=>Promise<AdminPreviewResponse>):Promise<boolean>{
 let base:URL;
 try{base=new URL(origin);}catch{return false}
 if(base.protocol!=='http:'||base.origin!==origin||base.username||base.password||
    !/^(?:127\.0\.0\.1|localhost|[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.localhost)$/i.test(base.hostname)||
    !Number.isInteger(Number(base.port))||Number(base.port)<1024||Number(base.port)>65535)return false;
 let path='/admin/login';const seen=new Set<string>();
 for(let hop=0;hop<=3;hop++){
  if(!loginRoutes.has(path)||seen.has(path))return false;
  seen.add(path);
  const result=await get(path);
  if(result.status===200){
   if(path==='/admin/login')return true; // existing pinned legacy direct login
   const directives=(result.robotsTag??'').split(',').map(x=>x.trim().toLowerCase());
   return directives.includes('noindex')&&directives.includes('nofollow');
  }
  if(!loginRedirects.has(result.status)||typeof result.location!=='string'||!result.location||
     result.location.startsWith('//')||/[\\\x00-\x20\x7f]/.test(result.location))return false;
  let dest:URL;
  try{dest=new URL(result.location,new URL(path,base));}catch{return false}
  if(dest.origin!==base.origin||dest.username||dest.password||dest.search||dest.hash||
     !loginRoutes.has(dest.pathname)||seen.has(dest.pathname))return false;
  path=dest.pathname;
 }
 return false;
}
async function until<T>(fn:()=>Promise<T>,test:(v:T)=>boolean,seconds=90){for(let i=0;i<seconds;i++){try{const v=await fn();if(test(v))return v;}catch{}await pause(1000);}throw Error('Readiness check failed');}
export class MasterProvisioner {
 private running=false; private closing=false; private current:Promise<void>|null=null;
 private readonly submittedPasswords=new Map<string,{secret:Buffer;timer:ReturnType<typeof setTimeout>}>();
 private forgetPassword(jobId:string){const old=this.submittedPasswords.get(jobId);if(old){clearTimeout(old.timer);old.secret.fill(0);this.submittedPasswords.delete(jobId);}}
 rememberSubmittedPassword(jobId:string,password:string){
  const row=this.r.one('SELECT a.verified_at,j.status FROM submitted_site_admins a JOIN provisioning_jobs j ON j.website_id=a.website_id WHERE j.id=?',jobId);
  if(!row)throw fail('Submitted administrator credential unavailable');
  if(row.verified_at||row.status==='completed')return true;
  if(!this.submittedPasswords.has(jobId)&&this.submittedPasswords.size>=8)return false;
  this.forgetPassword(jobId);
  const timer=setTimeout(()=>this.forgetPassword(jobId),45*60*1000);timer.unref();
  this.submittedPasswords.set(jobId,{secret:Buffer.from(password,'utf8'),timer});
  return true;
 }
 private submittedPassword(jobId:string){return this.submittedPasswords.get(jobId)?.secret.toString('utf8');}
 constructor(private r:Registry,private source:string,private localStagingDomain='localhost'){if(localStagingDomain!=='localhost')throw fail('Only local localhost staging is configured',503);}
 validate(name:string,submitted=false){if(process.platform!=='win32')throw fail('Local master adapter requires Windows',503);if(submitted){if(!/^[\p{L}\p{N}][\p{L}\p{M}\p{N} .,&'!()_+-]{1,59}$/u.test(name))throw fail('Website title requires 2-60 supported letters, numbers, spaces or punctuation',400);}else if(!/^[a-zA-Z0-9 ]{2,60}$/.test(name))throw fail('Template requires a website name of 2-60 letters, numbers and spaces',400);}
 init(){this.r.tx(()=>{for(const j of this.r.all("SELECT j.id,j.website_id FROM provisioning_jobs j JOIN managed_sites m ON m.website_id=j.website_id WHERE j.status='running'")){this.r.run("UPDATE provisioning_steps SET status='failed',finished_at=?,message='Interrupted; verify resources before retry' WHERE job_id=? AND status='running'",now(),String(j.id));this.r.run("UPDATE provisioning_jobs SET status='failed',retryable=1,error_code='INTERRUPTED',updated_at=? WHERE id=?",now(),String(j.id));this.r.run("UPDATE websites SET status='failed',updated_at=? WHERE id=?",now(),String(j.website_id));}});this.kick();}
 register(id:string,jobId:string){const siteId='s'+id.replaceAll('-','').slice(0,24);this.r.run('INSERT INTO managed_sites(website_id,site_id,created_at) VALUES(?,?,?) ON CONFLICT(website_id) DO NOTHING',id,siteId,now());steps.forEach((step,i)=>this.r.run("INSERT INTO provisioning_steps(job_id,step,position,status) VALUES(?,?,?,'pending') ON CONFLICT(job_id,step) DO NOTHING",jobId,step,i+1));this.r.run("UPDATE databases SET provider='postgresql',status='pending' WHERE website_id=?",id);}
 details(id:string){return this.r.all('SELECT step,status,position,started_at,finished_at,message FROM provisioning_steps WHERE job_id=? ORDER BY position',id);}
 async retry(id:string,actor:string,administratorPassword?:string){
  const j=this.r.one('SELECT j.* FROM provisioning_jobs j JOIN managed_sites m ON m.website_id=j.website_id WHERE j.id=?',id);if(!j)throw fail('Managed job not found',404);
  if(j.status==='queued'||j.status==='running'||j.status==='completed')return j;
  if(j.status!=='failed'||!j.retryable)throw fail('Job cannot be retried');
  const submitted=this.r.one('SELECT password_hash,verified_at FROM submitted_site_admins WHERE website_id=?',String(j.website_id));
  if(submitted&&!submitted.verified_at){
   if(!administratorPassword||!await verifyMasterPassword(administratorPassword,String(submitted.password_hash)))throw fail('Re-enter the original administrator password to retry verification');
   if(!this.rememberSubmittedPassword(id,administratorPassword))throw fail('Provisioning credential queue is busy. Retry later.',503);
  }else if(administratorPassword!==undefined)throw fail('Administrator password is not required for this retry',400);
  this.r.tx(()=>{
   // Password verification is asynchronous; recheck job status under the
   // write transaction before resetting a potentially already retried job.
   const latest=this.r.one('SELECT status,retryable FROM provisioning_jobs WHERE id=?',id);
   if(!latest||latest.status!=='failed'||!latest.retryable)return;
   this.r.run("UPDATE provisioning_jobs SET status='queued',error_code=NULL,retryable=0,updated_at=? WHERE id=?",now(),id);this.r.run("UPDATE provisioning_steps SET status='pending',started_at=NULL,finished_at=NULL,message=NULL WHERE job_id=? AND status='failed'",id);this.r.run("UPDATE websites SET status='pending',updated_at=? WHERE id=?",now(),String(j.website_id));this.r.run("UPDATE databases SET status='pending' WHERE website_id=?",String(j.website_id));this.r.audit(actor,'provision.retry',id);});
  this.kick();return this.r.one('SELECT * FROM provisioning_jobs WHERE id=?',id);
 }
 kick(){if(this.running||this.closing)return;this.running=true;this.current=Promise.resolve().then(async()=>{while(!this.closing){const j=this.r.one("SELECT j.* FROM provisioning_jobs j JOIN managed_sites m ON m.website_id=j.website_id WHERE j.status='queued' ORDER BY j.created_at LIMIT 1");if(!j)break;await this.work(j);}}).finally(()=>{this.running=false;this.current=null;});this.current.catch(()=>{});}
 async close(){this.closing=true;try{await this.current;}finally{for(const id of this.submittedPasswords.keys())this.forgetPassword(id);}}
 async allocate(id:string){let m=this.r.one('SELECT * FROM managed_sites WHERE website_id=?',id)!;if(m.port_base)return Number(m.port_base);for(let p=18000;p<24000;p+=4){if(this.r.one('SELECT website_id FROM managed_sites WHERE port_base=?',p))continue;if(!(await Promise.all([p,p+1,p+2,p+3].map(portFree))).every(Boolean))continue;this.r.run('UPDATE managed_sites SET port_base=? WHERE website_id=?',p,id);return p;}throw Error('No isolated port block');}
 async work(j:Row){
  const job=String(j.id),id=String(j.website_id);const w=this.r.one('SELECT w.*,a.email AS email,c.demo_json,c.config_json FROM websites w JOIN accounts a ON a.id=w.owner_id JOIN website_config c ON c.website_id=w.id WHERE w.id=?',id)!;const m=this.r.one('SELECT * FROM managed_sites WHERE website_id=?',id)!;
  const submitted=this.r.one('SELECT username,password_hash,verified_at FROM submitted_site_admins WHERE website_id=?',id);
  const reentryError=()=>Object.assign(Error('Administrator password re-entry required'),{code:'OWNER_PASSWORD_REENTRY_REQUIRED'});
  let step:Step='validation';
  try{
   this.r.run("UPDATE provisioning_jobs SET status='running',attempts=attempts+1,updated_at=? WHERE id=?",now(),job);
   if(submitted&&!submitted.verified_at&&!this.submittedPassword(job))throw reentryError();
   if(submitted&&!/^scrypt-v2:[a-f0-9]{32}:[a-f0-9]{128}$/.test(String(submitted.password_hash)))throw Error('Invalid submitted administrator verifier');
   const siteId=String(m.site_id);if(!validId(siteId))throw Error('Invalid site identity');const dir=join(runtime,siteId),manifest=join(dir,'manifest.json'),snapshot=join(dir,'template');const base=await this.allocate(id);
   if(m.template_version&&existsSync(snapshot)&&hashTree(snapshot)!==m.template_version)throw Error('Pinned template changed');
   const initial=JSON.parse(String(w.config_json));
   const hostLabel=submitted?String(w.slug):siteId;
   if(!/^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$/.test(hostLabel)||hostLabel.length>63)throw Error('Invalid local staging label');
   const site:Site={id:siteId,origin:'http://'+hostLabel+'.'+this.localStagingDomain+':'+base,api:base+1,pg:base+2,redis:base+3,name:String(w.name),color:initial.color??'#145c43',topic:'General',title:'Welcome to '+String(w.name),email:String(w.email),demo:JSON.parse(String(w.demo_json)).length>0,...(initial.ownerName?{ownerName:initial.ownerName}:{}),...(submitted?{administratorUsername:String(submitted.username)}:{})};
   let secrets:Record<string,string>|undefined;
   const keys=()=>secrets??=JSON.parse(readFileSync(join(dir,'credentials.json'),'utf8')) as Record<string,string>;
   const run=async(action:string)=>{await new Promise<void>((ok,reject)=>{const child=spawn(process.execPath,[join(adapter,'local.mjs'),action,siteId],{cwd:project,env:{...process.env,CF_MASTER_ROOT:snapshot,CF_MASTER_MANIFEST:manifest},windowsHide:true,stdio:action==='build'?['ignore','pipe','pipe']:action==='schema'&&submitted?['pipe','ignore','ignore']:'ignore'});if(action==='schema'&&submitted){child.stdin?.on('error',()=>{});child.stdin?.end(JSON.stringify({administratorUsername:site.administratorUsername,administratorPasswordHash:String(submitted.password_hash)}));}if(action==='build'){let pending='';let bytes=0;const capture=(chunk:Buffer)=>{pending+=chunk.toString();const lines=pending.split(/\r?\n/);pending=lines.pop()??'';for(const line of lines){if(bytes>=128000)break;const safe=line.replace(/[a-f0-9]{64}/gi,'[redacted]').replace(/(?:postgres(?:ql)?|redis):\/\/\S+/gi,'[redacted-url]');appendFileSync(join(dir,'preview-build.log'),safe+'\n',{mode:0o600});bytes+=safe.length;}};child.stdout?.on('data',capture);child.stderr?.on('data',capture);}const timer=setTimeout(()=>{child.kill();reject(Object.assign(Error('Adapter timed out'),{code:'ETIMEDOUT'}));},35*60*1000);child.once('error',e=>{clearTimeout(timer);reject(e)});child.once('exit',code=>{clearTimeout(timer);if(code===0)ok();else reject(Object.assign(Error('Adapter failed'),{code:code??'SIGNALLED'}));});});};
   const sql=async(q:string,args:unknown[]=[])=>{const c=new pg.Client({host:'127.0.0.1',port:site.pg,user:site.id,database:'cf_'+site.id,password:keys().postgres,connectionTimeoutMillis:5000,statement_timeout:10000});try{await c.connect();return await c.query(q,args);}finally{await c.end();}};
   const identity=async()=>{const x=await sql("SELECT current_database() AS db,current_user AS actor,(SELECT rolsuper OR rolcreatedb OR rolcreaterole FROM pg_roles WHERE rolname=current_user) AS elevated,site_id,primary_origin FROM master_site");if(x.rowCount!==1||x.rows[0].db!=='cf_'+site.id||x.rows[0].actor!==site.id||x.rows[0].elevated||x.rows[0].site_id!==site.id||x.rows[0].primary_origin!==site.origin)throw Error('Database identity mismatch');};
   const api=()=>response(site,'/api/health',{port:site.api,host:'127.0.0.1:'+site.api});
   const healthy=(r:{status:number;body:string})=>{if(r.status!==200)return false;const x=JSON.parse(r.body);return x.db===true&&x.redis===true;};
   for(const s of steps){
    step=s;if(this.r.one('SELECT status FROM provisioning_steps WHERE job_id=? AND step=?',job,s)?.status==='completed'&&s!=='database'&&s!=='initialize')continue;
    this.r.tx(()=>{this.r.run("UPDATE provisioning_steps SET status='running',started_at=?,finished_at=NULL,message=NULL WHERE job_id=? AND step=?",now(),job,s);this.r.run('UPDATE provisioning_jobs SET step=?,updated_at=? WHERE id=?',s,now(),job);});
    switch(s){
     case 'validation': this.validate(site.name,!!submitted);if(!existsSync(join(adapter,'local.mjs'))||!existsSync(join(this.source,'master','001_identity.sql')))throw Error('Master template unavailable');mkdirSync(dir,{recursive:true});break;
     case 'template': {
      if(!existsSync(snapshot)){const staged=join(dir,'template-'+randomUUID());mkdirSync(staged,{recursive:true});for(const [folder,files] of Object.entries(sourceFiles)){const from=join(this.source,folder),to=join(staged,folder);mkdirSync(to,{recursive:true});for(const entry of files){const dest=join(to,entry);mkdirSync(resolve(dest,'..'),{recursive:true});safeCopy(join(from,entry),dest);}symlinkSync(join(from,'node_modules'),join(to,'node_modules'),'junction');}renameSync(staged,snapshot);}
      if(!existsSync(manifest))writeFileSync(manifest,JSON.stringify(site),{flag:'wx',mode:0o600});else if(JSON.stringify(JSON.parse(readFileSync(manifest,'utf8')))!==JSON.stringify(site))throw Error('Manifest mismatch');
      this.r.run('UPDATE managed_sites SET template_version=? WHERE website_id=?',hashTree(snapshot),id);break;}
     case 'registry': if(!this.r.one('SELECT id FROM databases WHERE website_id=?',id))throw Error('Registry missing');break;
     case 'database': await run('database');await sql('SELECT 1');break;
     case 'schema': await run('schema');await identity();if(!(await sql('SELECT count(*)::int AS n FROM schema_migrations')).rows[0]?.n)throw Error('No migrations');break;
     case 'owner': await identity();if((await sql(submitted?"SELECT 1 FROM users WHERE email=$1 AND username=$2 AND password_hash=$3 AND role='admin' AND status='active'":"SELECT 1 FROM users WHERE email=$1 AND role='admin' AND status='active'",submitted?[site.email,site.administratorUsername,submitted.password_hash]:[site.email])).rowCount!==1)throw Error('Owner missing or credential mismatch');break;
     case 'defaults': {const x=await sql("SELECT value FROM settings WHERE key='site_title'");if(x.rows[0]?.value!==site.name)throw Error('Default configuration mismatch');break;}
     case 'initialize': {let ready=false;try{ready=healthy(await api());}catch{}if(!ready)await run('api');await until(api,healthy);break;}
     case 'preview': {const loginReady=()=>verifyAdminLoginPage(site.origin,path=>response(site,path));let ready=false;try{ready=await loginReady();}catch{}if(!ready){if(!existsSync(join(dir,'preview-build.ok'))){await run('build');writeFileSync(join(dir,'preview-build.ok'),'verified build',{flag:'wx'});}await run('web');}await until(loginReady,x=>x===true,120);break;}
     case 'testing': {
      await identity();if(!healthy(await api()))throw Error('Health failed');
      const home=await response(site,'/');for(const route of ['/blog','/about',...(site.demo?['/blog/welcome']:[])]){if((await response(site,route)).status!==200)throw Error('Template page rendering failed');}if(!await verifyAdminLoginPage(site.origin,path=>response(site,path)))throw Error('Admin login page rendering or indexing protection failed');const publicSettings=await response(site,'/api/settings/public');if(home.status!==200||publicSettings.status!==200||JSON.parse(publicSettings.body).settings.site_title!==site.name)throw Error('Rendering or configuration failed');
      if((await response(site,'/',{host:'unregistered.example'})).status!==421||(await response(site,'/api/admin/settings')).status!==401)throw Error('Authorization failed');
       const password=submitted?this.submittedPassword(job):keys().password;if(!password){if(submitted)throw reentryError();throw Error('Owner credential missing');}
       const login=await response(site,'/api/auth/login',{method:'POST',origin:site.origin,body:{email:site.email,password}});
       if(login.status!==200)throw Error('Owner login failed');const cookie=login.cookies.map(x=>x.split(';')[0]).join('; ');
       let usernameCookie='';
       try{
        if(!cookie||(await response(site,'/api/auth/me',{cookie})).status!==200||(await response(site,'/api/admin/settings',{cookie})).status!==200)throw Error('Owner permission failed');
        if(submitted){
         const byUsername=await response(site,'/api/auth/login',{method:'POST',origin:site.origin,body:{identifier:site.administratorUsername,password}});
         usernameCookie=byUsername.cookies.map(x=>x.split(';')[0]).join('; ');
         const a=JSON.parse(login.body).user,b=byUsername.status===200?JSON.parse(byUsername.body).user:null;
         if(!a||!b||String(a.id)!==String(b.id)||a.email!==site.email||b.email!==site.email||a.role!=='admin'||b.role!=='admin'||!usernameCookie||(await response(site,'/api/admin/settings',{cookie:usernameCookie})).status!==200)throw Error('Submitted username login failed');
        }
        for(const peer of this.r.all("SELECT preview_url,port_base,site_id FROM managed_sites WHERE website_id<>? AND preview_url IS NOT NULL",id)){const u=new URL(String(peer.preview_url));const other={...site,origin:u.origin};if((await response(other,'/api/auth/me',{cookie})).status!==401)throw Error('Peer session accepted');const peerDb=new pg.Client({host:'127.0.0.1',port:Number(peer.port_base)+2,user:site.id,password:keys().postgres,database:'cf_'+String(peer.site_id),connectionTimeoutMillis:3000});let denied=false;try{await peerDb.connect();}catch(e){denied=['28P01','28000'].includes(String((e as {code?:string}).code));}finally{await peerDb.end();}if(!denied)throw Error('Peer database isolation not proven');}
       }finally{
        try{await response(site,'/api/auth/logout',{method:'POST',origin:site.origin,cookie,body:{}});}finally{if(usernameCookie)await response(site,'/api/auth/logout',{method:'POST',origin:site.origin,cookie:usernameCookie,body:{}});}
       }
       break;}
     case 'verification': await identity();if(!healthy(await api())||(await response(site,'/')).status!==200)throw Error('Final health failed');await run('backup');break;
    }
    this.r.tx(()=>{
     this.r.run("UPDATE provisioning_steps SET status='completed',finished_at=?,message='Verified' WHERE job_id=? AND step=?",now(),job,s);
     if(s==='testing'&&submitted)this.r.run('UPDATE submitted_site_admins SET verified_at=? WHERE website_id=?',now(),id);
    });
    if(s==='testing'&&submitted)this.forgetPassword(job);
   }
   if(submitted&&!this.r.one('SELECT verified_at FROM submitted_site_admins WHERE website_id=? AND verified_at IS NOT NULL',id))throw reentryError();
   this.r.tx(()=>{this.r.run("UPDATE managed_sites SET preview_url=? WHERE website_id=?",site.origin,id);this.r.run("UPDATE databases SET provider='postgresql',reference=?,status='ready' WHERE website_id=?", 'cf_'+site.id,id);this.r.run("UPDATE websites SET status='active',updated_at=? WHERE id=?",now(),id);this.r.run("UPDATE accounts SET status='active' WHERE id=(SELECT owner_id FROM websites WHERE id=?) AND role='owner'",id);this.r.run("UPDATE provisioning_jobs SET status='completed',step='verification',retryable=0,error_code=NULL,updated_at=? WHERE id=?",now(),job);this.r.audit(null,'provision.completed',job);});
  }catch(error){const reason=String((error as {code?:string|number})?.code??'');const code=reason==='OWNER_PASSWORD_REENTRY_REQUIRED'?reason:'MASTER_'+step.toUpperCase()+'_FAILED';const diagnostic=/^(?:[A-Z0-9_]{1,32}|[0-9]{1,3})$/.test(reason)?code+' ('+reason+')':code;this.r.tx(()=>{this.r.run("UPDATE provisioning_steps SET status='failed',finished_at=?,message=? WHERE job_id=? AND step=?",now(),diagnostic,job,step);this.r.run("UPDATE provisioning_jobs SET status='failed',step=?,retryable=1,error_code=?,updated_at=? WHERE id=?",step,code,now(),job);this.r.run("UPDATE websites SET status='failed',updated_at=? WHERE id=?",now(),id);this.r.run("UPDATE databases SET status='failed' WHERE website_id=?",id);this.r.audit(null,'provision.failure',job,'failure',code);});}finally{this.forgetPassword(job);}
 }
 reveal(id:string,actor:string){if(this.r.one('SELECT 1 FROM submitted_site_admins WHERE website_id=?',id))throw fail('Submitted administrator credentials cannot be revealed');const x=this.r.one("SELECT m.*,w.status,a.email FROM managed_sites m JOIN websites w ON w.id=m.website_id JOIN accounts a ON a.id=w.owner_id WHERE m.website_id=?",id);if(!x||x.status!=='active'||!x.preview_url||x.owner_revealed_at)throw fail('Initial credential unavailable');const siteId=String(x.site_id);if(!validId(siteId))throw fail('Invalid site');const k=JSON.parse(readFileSync(join(runtime,siteId,'credentials.json'),'utf8'));this.r.tx(()=>{const result=this.r.run("UPDATE managed_sites SET owner_revealed_at=? WHERE website_id=? AND owner_revealed_at IS NULL",now(),id);if(result.changes!==1)throw fail('Credential already shown');this.r.audit(actor,'owner.initial_credential',id);});return {email:x.email,password:k.password,login:String(x.preview_url)+'/admin/login'};}
}
