import {spawn} from 'node:child_process';
import {join} from 'node:path';
import type {Registry} from '../../database/connection.js';
import {listAccessibleRepositories} from './github.js';

export const GITHUB_AUTHORIZATIONS_URL='https://github.com/settings/apps/authorizations';
const DEVICE_URI='https://github.com/login/device';
const DEVICE_ENDPOINT='https://github.com/login/device/code';
const TOKEN_ENDPOINT='https://github.com/login/oauth/access_token';
const USER_ENDPOINT='https://api.github.com/user';
const DEVICE_GRANT='urn:ietf:params:oauth:grant-type:device_code';
const MAX_RESPONSE_BYTES=65536,REQUEST_TIMEOUT_MS=15000,REFRESH_SKEW_MS=60000;

export type GitHubAuthorizationStatus='disconnected'|'pending'|'connected'|'expired'|'permission_error'|'connection_failed';
export type GitHubAuthorizationState={
 status:GitHubAuthorizationStatus;clientId:string|null;login:string|null;expiresAt?:number|null;
 userCode?:string;verificationUri?:string;interval?:number;deviceExpiresAt?:number;error?:string;
};
export interface GitHubAuthorizationVault {
 encrypt(plaintext:string):Promise<string>;
 decrypt(ciphertext:string):Promise<string>;
}
export type GitHubAuthorizationOptions={fetch?:typeof fetch;vault?:GitHubAuthorizationVault;clock?:()=>number;validateRepositoryPermissions?:(token:string)=>Promise<boolean>};
type Terminal=Exclude<GitHubAuthorizationStatus,'pending'|'connected'>;
type Identity={id:string;login:string};
type SecretTokens={access:string;refresh:string;expiresAt:number;refreshExpiresAt:number};
type SealedTokens=SecretTokens&{clientId:string;userId:string;login:string};
type Stored={revision:number;status:Exclude<GitHubAuthorizationStatus,'pending'>;clientId:string|null;login:string|null;userId:string|null;expiresAt:number|null;refreshExpiresAt:number|null;cipher:string|null;errorCode:string|null};
type Pending={
 revision:number;actor:string;binding:string;clientId:string;startedAt:number;
 deviceCode?:string;userCode?:string;deadline:number;interval:number;nextPollAt:number;
 starting?:Promise<GitHubAuthorizationState>;polling?:Promise<GitHubAuthorizationState>;
};

const messages:Record<string,string>={
 DEVICE_DISABLED:'Enable device flow in the GitHub App settings, then reconnect.',
 CLIENT_INVALID:'GitHub App client ID was not accepted. Check the app settings.',
 ACCESS_DENIED:'GitHub authorization was declined. Reconnect to try again.',
 DEVICE_EXPIRED:'The device code or local authorization session expired. Reconnect to try again.',
 TOKEN_EXPIRED:'GitHub authorization expired. Reconnect to continue.',
 TOKEN_POLICY:'GitHub did not return an expiring, fine-grained GitHub App user token with a refresh token.',
 USER_DENIED:'GitHub did not verify the authorized user or the account changed.',
 INSTALLATION_PERMISSIONS:'GitHub App installation permissions could not be verified as read-only Contents and Metadata. Review the app permissions and reconnect.',
 VAULT_FAILED:'Windows protected credential storage is unavailable. Reconnect after resolving local storage.',
 CONNECTION_FAILED:'GitHub authorization could not be completed. Reconnect to try again.',
};
class AuthFailure extends Error{
 constructor(readonly authStatus:Terminal,readonly code:string){super(messages[code]??messages.CONNECTION_FAILED);}
}
const fail=(status:Terminal,code:string)=>new AuthFailure(status,code);
const denied=()=>Object.assign(new Error('Device authorization belongs to a different or expired Super Admin session.'),{statusCode:403});
const busy=()=>Object.assign(new Error('A device authorization is already pending in another Super Admin session.'),{statusCode:409});
const invalidClient=()=>Object.assign(new Error('Enter the GitHub App client ID, not a token, URL or client secret.'),{statusCode:400});
const object=(v:unknown):Record<string,unknown>=>{
 if(!v||typeof v!=='object'||Array.isArray(v))throw fail('connection_failed','CONNECTION_FAILED');return v as Record<string,unknown>;
};
function numberIn(v:unknown,min:number,max:number){return typeof v==='number'&&Number.isSafeInteger(v)&&v>=min&&v<=max;}
function clientValid(value:unknown):value is string{
 return typeof value==='string'&&/^[A-Za-z][A-Za-z0-9._-]{5,127}$/.test(value)&&!/^(?:gh[pousr]_|github_pat_)/i.test(value);
}
function rawToken(value:unknown,prefix:'ghu_'|'ghr_'):value is string{
 return typeof value==='string'&&value.startsWith(prefix)&&/^[A-Za-z0-9_]{12,512}$/.test(value);
}
function tokenSet(obj:Record<string,unknown>,time:number):SecretTokens{
 if(!rawToken(obj.access_token,'ghu_')||!rawToken(obj.refresh_token,'ghr_')||obj.scope!==''||
    typeof obj.token_type!=='string'||obj.token_type.toLowerCase()!=='bearer'||
    !numberIn(obj.expires_in,1,28800)||!numberIn(obj.refresh_token_expires_in,1,15897600)||
    Number(obj.refresh_token_expires_in)<Number(obj.expires_in))throw fail('permission_error','TOKEN_POLICY');
 return {access:obj.access_token,refresh:obj.refresh_token,expiresAt:time+Number(obj.expires_in)*1000,refreshExpiresAt:time+Number(obj.refresh_token_expires_in)*1000};
}
function identity(value:Record<string,unknown>):Identity{
 if(typeof value.login!=='string'||!/^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$/.test(value.login)||!numberIn(value.id,1,Number.MAX_SAFE_INTEGER))throw fail('permission_error','USER_DENIED');
 return {id:String(value.id),login:value.login};
}
function oauthError(raw:unknown):AuthFailure{
 switch(raw){
  case 'device_flow_disabled':return fail('permission_error','DEVICE_DISABLED');
  case 'incorrect_client_credentials':return fail('permission_error','CLIENT_INVALID');
  case 'access_denied':return fail('permission_error','ACCESS_DENIED');
  case 'expired_token':case 'token_expired':case 'incorrect_device_code':case 'bad_verification_code':return fail('expired','DEVICE_EXPIRED');
  case 'bad_refresh_token':case 'invalid_grant':case 'refresh_token_expired':return fail('expired','TOKEN_EXPIRED');
  default:return fail('connection_failed','CONNECTION_FAILED');
 }
}
function publicError(error:unknown,fallback='CONNECTION_FAILED'){return error instanceof AuthFailure?error:fail('connection_failed',fallback);}
function sealedValid(v:unknown,s:Stored):SealedTokens{
 const x=object(v);
 if(!rawToken(x.access,'ghu_')||!rawToken(x.refresh,'ghr_')||x.clientId!==s.clientId||x.userId!==s.userId||x.login!==s.login||
  x.expiresAt!==s.expiresAt||x.refreshExpiresAt!==s.refreshExpiresAt||!numberIn(x.expiresAt,1,Number.MAX_SAFE_INTEGER)||
  !numberIn(x.refreshExpiresAt,1,Number.MAX_SAFE_INTEGER))throw fail('connection_failed','VAULT_FAILED');
 return {access:x.access,refresh:x.refresh,clientId:String(x.clientId),userId:String(x.userId),login:String(x.login),expiresAt:Number(x.expiresAt),refreshExpiresAt:Number(x.refreshExpiresAt)};
}

/** Windows DPAPI CurrentUser. Secrets travel through private child stdin/stdout pipes only.
 * The command is static, stdout is captured in process memory, stderr discarded, and no
 * secret enters the command line, environment, logging, temporary file, or plaintext DB.
 */
export class WindowsDpapiVault implements GitHubAuthorizationVault{
 private crypt(input:string,encrypt:boolean):Promise<string>{
  if(process.platform!=='win32')return Promise.reject(fail('connection_failed','VAULT_FAILED'));
  // Fixed code; the only variable in the static command is which fixed DPAPI operation runs.
  const script=[
   "$ErrorActionPreference='Stop';[Console]::InputEncoding=[Text.Encoding]::UTF8;[Console]::OutputEncoding=[Text.Encoding]::UTF8;",
   'Add-Type -AssemblyName System.Security;',
   "$value=[Console]::In.ReadToEnd();$entropy=[Text.Encoding]::UTF8.GetBytes('ContentFlow Super Admin GitHub authorization v1');",
   encrypt
    ?'$bytes=[Text.Encoding]::UTF8.GetBytes($value);$out=[Security.Cryptography.ProtectedData]::Protect($bytes,$entropy,[Security.Cryptography.DataProtectionScope]::CurrentUser);[Console]::Out.Write([Convert]::ToBase64String($out));'
    :'$bytes=[Convert]::FromBase64String($value);$out=[Security.Cryptography.ProtectedData]::Unprotect($bytes,$entropy,[Security.Cryptography.DataProtectionScope]::CurrentUser);[Console]::Out.Write([Text.Encoding]::UTF8.GetString($out));',
  ].join('');
  return new Promise<string>((resolve,reject)=>{
   const executable=join(process.env.SystemRoot??'C:\\Windows','System32','WindowsPowerShell','v1.0','powershell.exe');
   const processHandle=spawn(executable,['-NoLogo','-NoProfile','-NonInteractive','-EncodedCommand',Buffer.from(script,'utf16le').toString('base64')],{windowsHide:true,stdio:['pipe','pipe','ignore']});
   let settled=false,size=0;const chunks:Buffer[]=[];
   const finish=(value?:string)=>{
    if(settled)return;settled=true;clearTimeout(timer);
    for(const b of chunks)b.fill(0);
    if(value===undefined)reject(fail('connection_failed','VAULT_FAILED'));else resolve(value);
   };
   const timer=setTimeout(()=>{processHandle.kill();finish();},REQUEST_TIMEOUT_MS);
   processHandle.stdout.on('data',(chunk:Buffer)=>{size+=chunk.length;if(size>MAX_RESPONSE_BYTES){processHandle.kill();finish();return;}chunks.push(chunk);});
   processHandle.once('error',()=>finish());
   processHandle.stdin.once('error',()=>finish());
   processHandle.once('close',code=>{if(code!==0||size===0)return finish();const bytes=Buffer.concat(chunks),out=bytes.toString('utf8');bytes.fill(0);finish(out);});
   processHandle.stdin.end(input,'utf8');
  });
 }
 encrypt(plaintext:string){return this.crypt(plaintext,true);}
 decrypt(ciphertext:string){return this.crypt(ciphertext,false);}
}

async function boundedJson(response:Response){
 const length=response.headers.get('content-length');
 if(length!==null&&(!/^\d+$/.test(length)||Number(length)>MAX_RESPONSE_BYTES))throw fail('connection_failed','CONNECTION_FAILED');
 if(!response.body)throw fail('connection_failed','CONNECTION_FAILED');
 const reader=response.body.getReader(),chunks:Uint8Array[]=[];let total=0;
 try{
  while(true){const {done,value}=await reader.read();if(done)break;if(value){total+=value.byteLength;if(total>MAX_RESPONSE_BYTES){await reader.cancel();throw fail('connection_failed','CONNECTION_FAILED');}chunks.push(value);}}
  const bytes=Buffer.concat(chunks.map(chunk=>Buffer.from(chunk)));
  try{return object(JSON.parse(bytes.toString('utf8')));}finally{bytes.fill(0);}
 }finally{reader.releaseLock();}
}

export class GitHubAuthorization{
 private readonly request:typeof fetch;private readonly vault:GitHubAuthorizationVault;private readonly clock:()=>number;private readonly validatePermissions:(token:string)=>Promise<boolean>;
 private pending?:Pending;
 private completedBinding?:{revision:number;actor:string;binding:string};
 private accessing?:{revision:number;promise:Promise<string|null>};
 constructor(private readonly r:Registry,options:GitHubAuthorizationOptions={}){
  this.request=options.fetch??fetch;this.vault=options.vault??new WindowsDpapiVault();this.clock=options.clock??Date.now;
  this.validatePermissions=options.validateRepositoryPermissions??(async token=>(await listAccessibleRepositories(token,{fetch:this.request})).status==='ready');
 }
 private read():Stored{
  const s=this.r.one('SELECT * FROM github_authorization WHERE id=1');
  if(!s)throw new Error('GitHub authorization migration required.');
  return {revision:Number(s.revision),status:String(s.status) as Stored['status'],clientId:s.client_id===null?null:String(s.client_id),login:s.github_login===null?null:String(s.github_login),
   userId:s.github_user_id===null?null:String(s.github_user_id),expiresAt:s.access_expires_at===null?null:Number(s.access_expires_at),refreshExpiresAt:s.refresh_expires_at===null?null:Number(s.refresh_expires_at),
   cipher:s.encrypted_tokens===null?null:String(s.encrypted_tokens),errorCode:s.error_code===null?null:String(s.error_code)};
 }
 private sameSession(actor:string,binding:string){
  if(!/^[a-f0-9]{64}$/.test(binding))return false;
  return !!this.r.one("SELECT a.id FROM sessions s JOIN accounts a ON a.id=s.account_id WHERE s.token_hash=? AND s.account_id=? AND s.expires_at>? AND a.role='super_admin' AND a.status='active'",binding,actor,this.clock());
 }
 private assertSession(actor:string,binding:string){if(!this.sameSession(actor,binding))throw denied();}
 private assertAdmin(actor:string){if(!this.r.one("SELECT id FROM accounts WHERE id=? AND role='super_admin' AND status='active'",actor))throw denied();}
 private reset(actor:string|null,clientId:string|null,action:string,expectedRevision?:number){
  // A new revision fences all older in-flight device, user verification and refresh calls.
  this.pending=undefined;this.completedBinding=undefined;this.accessing=undefined;
  return this.r.tx(()=>{
   const sql="UPDATE github_authorization SET revision=revision+1,status='disconnected',client_id=?,github_login=NULL,github_user_id=NULL,access_expires_at=NULL,refresh_expires_at=NULL,encrypted_tokens=NULL,error_code=NULL,updated_at=? WHERE id=1";
   const updated=expectedRevision===undefined?this.r.run(sql,clientId,this.clock()):this.r.run(sql+' AND revision=?',clientId,this.clock(),expectedRevision);
   if(Number(updated.changes)===1)this.r.audit(actor,action,null,'success','Local GitHub authorization state cleared');
   return this.read().revision;
  });
 }
 private terminal(revision:number,status:Terminal,code:string,actor:string|null,expectedCipher?:string){
  const pending=this.pending;if(pending?.revision===revision)this.pending=undefined;
  this.r.tx(()=>{
   const args=[status,code,this.clock(),revision] as [string,string,number,number];
   const sql="UPDATE github_authorization SET status=?,github_login=NULL,github_user_id=NULL,access_expires_at=NULL,refresh_expires_at=NULL,encrypted_tokens=NULL,error_code=?,updated_at=? WHERE id=1 AND revision=?";
   const updated=expectedCipher===undefined?this.r.run(sql,...args):this.r.run(sql+' AND encrypted_tokens=?',...args,expectedCipher);
   if(Number(updated.changes)===1)this.r.audit(actor,'github.authorization.failure',null,'failure',code);
  });
 }
 private usablePending(p:Pending){
  if(this.pending!==p||this.read().revision!==p.revision)return false;
  if(this.clock()>=p.deadline||!this.sameSession(p.actor,p.binding)){
   const actor=this.r.one('SELECT id FROM accounts WHERE id=?',p.actor)?p.actor:null;
   this.terminal(p.revision,'expired','DEVICE_EXPIRED',actor);return false;
  }
  return true;
 }
 status(binding?:string):GitHubAuthorizationState{
  const p=this.pending;
  if(p&&this.usablePending(p)){
   const owns=binding===p.binding;
   return {status:'pending',clientId:p.clientId,login:null,expiresAt:null,
    ...(owns&&p.userCode?{userCode:p.userCode,verificationUri:DEVICE_URI,interval:p.interval,deviceExpiresAt:p.deadline}:{})};
  }
  const s=this.read();
  const status=s.status==='connected'&&s.expiresAt!==null&&s.expiresAt<=this.clock()?'expired':s.status;
  return {status,clientId:s.clientId,login:s.login,expiresAt:s.expiresAt,
   ...(s.errorCode&&messages[s.errorCode]?{error:messages[s.errorCode]}:status==='expired'?{error:messages.TOKEN_EXPIRED}:{})};
 }
 private async oauth(url:string,body:URLSearchParams){
  const res=await this.request(url,{method:'POST',redirect:'error',cache:'no-store',signal:AbortSignal.timeout(REQUEST_TIMEOUT_MS),
   headers:{accept:'application/json','content-type':'application/x-www-form-urlencoded','user-agent':'ContentFlow-Super-Admin'},body});
  const data=await boundedJson(res);
  if(!res.ok&&!data.error)throw fail(res.status===401||res.status===403?'permission_error':'connection_failed',res.status===401||res.status===403?'ACCESS_DENIED':'CONNECTION_FAILED');
  return data;
 }
 private async user(access:string){
  const res=await this.request(USER_ENDPOINT,{method:'GET',redirect:'error',cache:'no-store',signal:AbortSignal.timeout(REQUEST_TIMEOUT_MS),
   headers:{accept:'application/vnd.github+json',authorization:'Bearer '+access,'x-github-api-version':'2022-11-28','user-agent':'ContentFlow-Super-Admin'}});
  if(!res.ok)throw fail(res.status===401||res.status===403?'permission_error':'connection_failed',res.status===401||res.status===403?'USER_DENIED':'CONNECTION_FAILED');
  return identity(await boundedJson(res));
 }
 private async seal(value:SealedTokens){
  try{
   const plaintext=JSON.stringify(value),cipher=await this.vault.encrypt(plaintext);
   if(typeof cipher!=='string'||cipher.length<16||cipher.length>MAX_RESPONSE_BYTES||!/^[A-Za-z0-9+/]+={0,2}$/.test(cipher)||cipher===plaintext||cipher.includes(value.access)||cipher.includes(value.refresh))throw fail('connection_failed','VAULT_FAILED');
   const decoded=Buffer.from(cipher,'base64');const isPlain=decoded.toString('utf8')===plaintext;decoded.fill(0);if(isPlain)throw fail('connection_failed','VAULT_FAILED');
   return cipher;
  }catch{throw fail('connection_failed','VAULT_FAILED');}
 }
 start(clientId:string,actor:string,binding:string):Promise<GitHubAuthorizationState>{
  this.assertSession(actor,binding);
  if(!clientValid(clientId))throw invalidClient();
  const existing=this.pending;
  if(existing&&this.usablePending(existing)){
   if(existing.actor!==actor||existing.binding!==binding)throw busy();
   if(existing.clientId===clientId)return existing.starting??Promise.resolve(this.status(binding));
  }
  const revision=this.reset(actor,clientId,'github.authorization.start'),time=this.clock();
  const p:Pending={revision,actor,binding,clientId,startedAt:time,deadline:time+900000,interval:5,nextPollAt:time+5000};
  this.pending=p;
  p.starting=this.requestDevice(p);
  return p.starting;
 }
 private async requestDevice(p:Pending):Promise<GitHubAuthorizationState>{
  try{
   const data=await this.oauth(DEVICE_ENDPOINT,new URLSearchParams({client_id:p.clientId,scope:'offline_access'}));
   if(!this.usablePending(p))return this.status(p.binding);
   if(data.error)throw oauthError(data.error);
   if(typeof data.device_code!=='string'||!/^[A-Za-z0-9]{40}$/.test(data.device_code)||typeof data.user_code!=='string'||!/^[A-Z0-9]{4}-[A-Z0-9]{4}$/.test(data.user_code)||
    data.verification_uri!==DEVICE_URI||!numberIn(data.expires_in,1,900)||!numberIn(data.interval,1,900))throw fail('connection_failed','CONNECTION_FAILED');
   p.deviceCode=data.device_code;p.userCode=data.user_code;p.interval=Math.max(5,Number(data.interval));
   // Bound the deadline to the initial request time, rather than prolonging an expired response.
   p.deadline=p.startedAt+Number(data.expires_in)*1000;p.nextPollAt=this.clock()+p.interval*1000;
   this.usablePending(p);
  }catch(error){
   if(this.usablePending(p)){const e=publicError(error);this.terminal(p.revision,e.authStatus,e.code,p.actor);}
  }finally{p.starting=undefined;}
  return this.status(p.binding);
 }
 poll(actor:string,binding:string):Promise<GitHubAuthorizationState>{
  this.assertSession(actor,binding);
  const p=this.pending;
  if(!p)return Promise.resolve(this.status(binding));
  if(p.actor!==actor||p.binding!==binding)throw denied();
  if(!this.usablePending(p))return Promise.resolve(this.status(binding));
  if(p.starting)return p.starting;
  if(p.polling)return p.polling;
  if(!p.deviceCode||this.clock()<p.nextPollAt)return Promise.resolve(this.status(binding));
  p.nextPollAt=this.clock()+p.interval*1000;p.polling=this.requestPoll(p);return p.polling;
 }
 private async requestPoll(p:Pending):Promise<GitHubAuthorizationState>{
  try{
   const data=await this.oauth(TOKEN_ENDPOINT,new URLSearchParams({client_id:p.clientId,device_code:p.deviceCode!,grant_type:DEVICE_GRANT}));
   if(!this.usablePending(p))return this.status(p.binding);
   if(data.error==='authorization_pending'){p.nextPollAt=Math.max(p.nextPollAt,this.clock()+p.interval*1000);return this.status(p.binding);}
   if(data.error==='slow_down'){
    const supplied=numberIn(data.interval,1,900)?Number(data.interval):0;
    p.interval=Math.max(p.interval+5,supplied);p.nextPollAt=this.clock()+p.interval*1000;return this.status(p.binding);
   }
   if(data.error)throw oauthError(data.error);
   const tokens=tokenSet(data,this.clock()),who=await this.user(tokens.access);
   if(!this.usablePending(p))return this.status(p.binding);
   if(!await this.validatePermissions(tokens.access))throw fail('permission_error','INSTALLATION_PERMISSIONS');
   if(!this.usablePending(p))return this.status(p.binding);
   const cipher=await this.seal({...tokens,clientId:p.clientId,userId:who.id,login:who.login});
   if(!this.usablePending(p))return this.status(p.binding);
   if(tokens.expiresAt<=this.clock())throw fail('expired','TOKEN_EXPIRED');
   this.r.tx(()=>{
    const out=this.r.run("UPDATE github_authorization SET status='connected',github_login=?,github_user_id=?,access_expires_at=?,refresh_expires_at=?,encrypted_tokens=?,error_code=NULL,updated_at=? WHERE id=1 AND revision=?",who.login,who.id,tokens.expiresAt,tokens.refreshExpiresAt,cipher,this.clock(),p.revision);
    if(Number(out.changes)===1)this.r.audit(p.actor,'github.authorization.connected',null,'success','Fine-grained GitHub App user authorization verified');
   });
   if(this.pending===p){this.pending=undefined;this.completedBinding={revision:p.revision,actor:p.actor,binding:p.binding};}
  }catch(error){
   if(this.usablePending(p)){const e=publicError(error);this.terminal(p.revision,e.authStatus,e.code,p.actor);}
  }finally{p.polling=undefined;}
  return this.status(p.binding);
 }
 cancel(actor:string,binding:string):GitHubAuthorizationState{
  this.assertSession(actor,binding);
  const pending=this.pending,p=pending&&this.usablePending(pending)?pending:undefined;
  if(p&&(p.actor!==actor||p.binding!==binding))throw denied();
  const completed=this.completedBinding,current=this.read();
  if(p||(completed&&completed.actor===actor&&completed.binding===binding&&completed.revision===current.revision)){
   this.reset(actor,current.clientId,'github.authorization.cancelled',p?.revision??completed?.revision);
  }
  return this.status(binding);
 }
 disconnect(actor:string):GitHubAuthorizationState{
  this.assertAdmin(actor);this.reset(actor,null,'github.authorization.disconnected');return this.status();
 }
 /** Backend-only fail-closed action if a later live repository permission check detects excess access. */
 rejectPermissions(actor?:string):GitHubAuthorizationState{
  if(actor!==undefined)this.assertAdmin(actor);
  const s=this.read();
  if(s.status==='connected'&&s.cipher)this.terminal(s.revision,'permission_error','INSTALLATION_PERMISSIONS',actor??null,s.cipher);
  return this.status();
 }
 /** Backend-only. Never serialize the returned credential into an API response or log. */
 accessToken():Promise<string|null>{
  const s=this.read();
  if(s.status!=='connected'||!s.cipher)return Promise.resolve(null);
  if(this.accessing?.revision===s.revision)return this.accessing.promise;
  const operation={revision:s.revision,promise:Promise.resolve<string|null>(null)};
  operation.promise=this.readOrRefresh(s).finally(()=>{if(this.accessing===operation)this.accessing=undefined;});
  this.accessing=operation;return operation.promise;
 }
 private stillCurrent(s:Stored){const current=this.read();return current.revision===s.revision&&current.status==='connected'&&current.cipher===s.cipher;}
 private async readOrRefresh(s:Stored):Promise<string|null>{
  try{
   let old:SealedTokens;
   try{old=sealedValid(JSON.parse(await this.vault.decrypt(s.cipher!)),s);}catch{throw fail('connection_failed','VAULT_FAILED');}
   if(!this.stillCurrent(s))return null;
   if(old.refreshExpiresAt<=this.clock())throw fail('expired','TOKEN_EXPIRED');
   if(old.expiresAt>this.clock()+REFRESH_SKEW_MS)return old.access;
   const data=await this.oauth(TOKEN_ENDPOINT,new URLSearchParams({client_id:old.clientId,grant_type:'refresh_token',refresh_token:old.refresh}));
   if(!this.stillCurrent(s))return null;
   if(data.error)throw oauthError(data.error);
   const fresh=tokenSet(data,this.clock());
   // GitHub rotates BOTH tokens on refresh; never reuse a returned old refresh token.
   if(fresh.refresh===old.refresh||fresh.access===old.access)throw fail('permission_error','TOKEN_POLICY');
   const who=await this.user(fresh.access);
   if(!this.stillCurrent(s))return null;
   if(who.id!==old.userId)throw fail('permission_error','USER_DENIED');
   if(!await this.validatePermissions(fresh.access))throw fail('permission_error','INSTALLATION_PERMISSIONS');
   if(!this.stillCurrent(s))return null;
   const cipher=await this.seal({...fresh,clientId:old.clientId,userId:who.id,login:who.login});
   if(!this.stillCurrent(s))return null;
   if(fresh.expiresAt<=this.clock())throw fail('expired','TOKEN_EXPIRED');
   const updated=this.r.tx(()=>{
    const out=this.r.run("UPDATE github_authorization SET github_login=?,github_user_id=?,access_expires_at=?,refresh_expires_at=?,encrypted_tokens=?,error_code=NULL,updated_at=? WHERE id=1 AND revision=? AND encrypted_tokens=? AND status='connected'",who.login,who.id,fresh.expiresAt,fresh.refreshExpiresAt,cipher,this.clock(),s.revision,s.cipher!);
    if(Number(out.changes)===1)this.r.audit(null,'github.authorization.refreshed',null,'success','GitHub App credentials rotated');
    return Number(out.changes)===1;
   });
   return updated?fresh.access:null;
  }catch(error){
   // A failed refresh may have consumed the previous upstream credential. Fail closed;
   // never overwrite a reconnect/disconnect or a newer encrypted token from another call.
   if(this.stillCurrent(s)){const e=publicError(error);this.terminal(s.revision,e.authStatus,e.code,null,s.cipher!);}
   return null;
  }
 }
}
