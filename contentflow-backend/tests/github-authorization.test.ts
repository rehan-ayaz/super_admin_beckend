import {test} from 'node:test';
import assert from 'node:assert/strict';
import {randomBytes,randomUUID} from 'node:crypto';
import {Registry,now} from '../src/database/connection.js';
import {digest,token} from '../src/security/crypto.js';
import {GitHubAuthorization,WindowsDpapiVault,type GitHubAuthorizationVault} from '../src/modules/updates/github-authorization.js';

// Every credential below is synthetic and never sent to GitHub.
const clientId='Iv1.fixture-client';
const deviceCode='d'.repeat(40),userCode='ABCD-EFGH';
const original={access_token:'ghu_'+('A'.repeat(36)),refresh_token:'ghr_'+('B'.repeat(36)),scope:'',token_type:'bearer',expires_in:28800,refresh_token_expires_in:15897600};
const rotated={...original,access_token:'ghu_'+('C'.repeat(36)),refresh_token:'ghr_'+('D'.repeat(36))};
const device={device_code:deviceCode,user_code:userCode,verification_uri:'https://github.com/login/device',expires_in:900,interval:5};
const person={login:'fixture-user',id:42};
const json=(body:unknown,status=200)=>new Response(JSON.stringify(body),{status,headers:{'content-type':'application/json'}});
const defer=<T>()=>{let resolve!:(v:T)=>void;const promise=new Promise<T>(r=>{resolve=r;});return {resolve,promise};};
class TestVault implements GitHubAuthorizationVault{
 private readonly sealed=new Map<string,string>();
 async encrypt(value:string){const key=randomBytes(32).toString('base64');this.sealed.set(key,value);return key;}
 async decrypt(key:string){const value=this.sealed.get(key);if(value===undefined)throw new Error('Unknown fixture cipher');return value;}
}
function fixture(handler:(url:string,body:URLSearchParams,headers:Headers)=>Promise<Response>|Response,vault:GitHubAuthorizationVault=new TestVault(),installationPermissions:()=>Record<string,string>=()=>({metadata:'read',contents:'read'})){
 const r=new Registry(':memory:');r.migrate();let clock=Date.now();
 function actor(role='super_admin'){
  const id=randomUUID(),binding=digest(token());
  r.run('INSERT INTO accounts VALUES(?,?,?,?,?,?)',id,id+'@example.test',null,role,'active',now());
  r.run('INSERT INTO sessions VALUES(?,?,?,?)',binding,id,clock+86400000,digest(token()));return {id,binding};
 }
 const admin=actor(),other=actor(),viewer=actor('viewer');const calls:string[]=[];
 const fetchStub:typeof fetch=async(input,init)=>{
  const url=String(input),headers=new Headers(init?.headers);
  assert.equal(init?.redirect,'error');
  if(url.startsWith('https://api.github.com/user/installations?')){
   assert.equal(init?.method,'GET');assert.match(headers.get('authorization')??'',/^Bearer ghu_/);calls.push(url);
   return json({total_count:1,installations:[{id:123,suspended_at:null,permissions:installationPermissions()}]});
  }
  if(url.startsWith('https://api.github.com/user/installations/123/repositories?')){
   assert.equal(init?.method,'GET');assert.match(headers.get('authorization')??'',/^Bearer ghu_/);calls.push(url);
   return json({total_count:0,repositories:[]});
  }
  assert.equal(init?.cache,'no-store');
  assert.ok(['https://github.com/login/device/code','https://github.com/login/oauth/access_token','https://api.github.com/user'].includes(url));
  calls.push(url);
  const body=new URLSearchParams(String(init?.body??''));
  if(url.endsWith('/user'))assert.equal(init?.method,'GET');else{assert.equal(init?.method,'POST');assert.equal(body.has('client_secret'),false);}
  return handler(url,body,headers);
 };
 const options={fetch:fetchStub,vault,clock:()=>clock};
 const service=new GitHubAuthorization(r,options);
 const row=()=>r.one('SELECT * FROM github_authorization WHERE id=1')!;
 const log=()=>JSON.stringify(r.all('SELECT * FROM audit_logs'));
 const noSecrets=()=>{
  const output=JSON.stringify([service.status(),service.status(admin.binding),row(),log()]);
  for(const value of [deviceCode,original.access_token,original.refresh_token,rotated.access_token,rotated.refresh_token])assert.equal(output.includes(value),false);
 };
 return {r,admin,other,viewer,calls,options,service,row,log,noSecrets,advance:(ms:number)=>{clock+=ms;},close:()=>r.close()};
}
async function connect(f:ReturnType<typeof fixture>){
 await f.service.start(clientId,f.admin.id,f.admin.binding);f.advance(5000);
 const state=await f.service.poll(f.admin.id,f.admin.binding);assert.equal(state.status,'connected');return state;
}

test('device flow binds pending code to active session, deduplicates calls, respects polling and slow_down, seals verified token',async()=>{
 let polls=0,starts=0;
 const f=fixture((url,body,headers)=>{
  if(url.endsWith('/device/code')){starts++;assert.equal(body.get('scope'),'offline_access');assert.equal(body.get('client_id'),clientId);return json(device);}
  if(url.endsWith('/access_token')){
   polls++;assert.equal(body.get('grant_type'),'urn:ietf:params:oauth:grant-type:device_code');assert.equal(body.get('device_code'),deviceCode);
   if(polls===1)return json({error:'authorization_pending',error_description:deviceCode});
   if(polls===2)return json({error:'slow_down',interval:12});return json(original);
  }
  assert.equal(headers.get('authorization'),'Bearer '+original.access_token);return json(person);
 });
 try{
  const [a,b]=await Promise.all([f.service.start(clientId,f.admin.id,f.admin.binding),f.service.start(clientId,f.admin.id,f.admin.binding)]);
  assert.equal(starts,1);assert.deepEqual(a,b);assert.equal(a.status,'pending');assert.equal(a.userCode,userCode);assert.equal(a.verificationUri,device.verification_uri);assert.equal(a.interval,5);
  assert.equal(f.service.status(f.other.binding).userCode,undefined);assert.equal(f.service.status().userCode,undefined);
  assert.throws(()=>f.service.start(clientId,f.other.id,f.other.binding),/another Super Admin session/);
  assert.throws(()=>f.service.poll(f.other.id,f.other.binding),/different or expired/);
  assert.throws(()=>f.service.cancel(f.other.id,f.other.binding),/different or expired/);
  assert.throws(()=>f.service.start(clientId,f.viewer.id,f.viewer.binding),/different or expired/);
  assert.equal((await f.service.poll(f.admin.id,f.admin.binding)).status,'pending');assert.equal(polls,0);
  f.advance(5000);await f.service.poll(f.admin.id,f.admin.binding);assert.equal(polls,1);
  f.advance(5000);const slowed=await f.service.poll(f.admin.id,f.admin.binding);assert.equal(slowed.interval,12);assert.equal(polls,2);
  f.advance(11999);await f.service.poll(f.admin.id,f.admin.binding);assert.equal(polls,2);
  f.advance(1);const [connected,c2]=await Promise.all([f.service.poll(f.admin.id,f.admin.binding),f.service.poll(f.admin.id,f.admin.binding)]);
  assert.equal(polls,3);assert.deepEqual(connected,c2);assert.equal(connected.status,'connected');assert.equal(connected.login,person.login);assert.equal(connected.userCode,undefined);
  assert.equal(typeof f.row().encrypted_tokens,'string');assert.equal(await f.service.accessToken(),original.access_token);
  const restarted=new GitHubAuthorization(f.r,f.options);assert.equal(restarted.status().status,'connected');assert.equal(await restarted.accessToken(),original.access_token);
  f.noSecrets();assert.equal(f.log().includes(userCode),false);
 }finally{f.close();}
});

test('refresh is single-flight, rotates encrypted access and refresh tokens with same verified user identity',async()=>{
 let refreshes=0;
 const f=fixture((url,body,headers)=>{
  if(url.endsWith('/device/code'))return json(device);
  if(url.endsWith('/access_token')){
   if(body.get('grant_type')==='refresh_token'){refreshes++;assert.equal(body.get('refresh_token'),original.refresh_token);return json(rotated);}
   return json(original);
  }
  const authorization=headers.get('authorization');assert.ok(authorization==='Bearer '+original.access_token||authorization==='Bearer '+rotated.access_token);
  return json({...person,login:authorization==='Bearer '+rotated.access_token?'fixture-renamed':person.login});
 });
 try{
  await connect(f);const before=f.row().encrypted_tokens;
  f.advance(28750000);const [a,b,c]=await Promise.all([f.service.accessToken(),f.service.accessToken(),f.service.accessToken()]);
  assert.equal(refreshes,1);assert.deepEqual([a,b,c],[rotated.access_token,rotated.access_token,rotated.access_token]);assert.notEqual(f.row().encrypted_tokens,before);
  assert.equal(f.service.status().login,'fixture-renamed');assert.equal(f.service.status().status,'connected');f.noSecrets();
  const disconnected=f.service.disconnect(f.admin.id);assert.equal(disconnected.status,'disconnected');assert.equal(f.row().encrypted_tokens,null);assert.equal(await f.service.accessToken(),null);
 }finally{f.close();}
});

test('cancellation, disconnect and session expiry fence delayed device/poll responses',async()=>{
 const pollWait=defer<Response>(),startWait=defer<Response>();let deferredStart=false,pollRequests=0;
 const f=fixture((url)=>{
  if(url.endsWith('/device/code'))return deferredStart?startWait.promise:json(device);
  if(url.endsWith('/access_token')){pollRequests++;return pollWait.promise;}
  return json(person);
 });
 try{
  await f.service.start(clientId,f.admin.id,f.admin.binding);f.advance(5000);
  const late=f.service.poll(f.admin.id,f.admin.binding);assert.equal(pollRequests,1);
  assert.equal(f.service.cancel(f.admin.id,f.admin.binding).status,'disconnected');
  pollWait.resolve(json(original));assert.equal((await late).status,'disconnected');assert.equal(f.row().encrypted_tokens,null);
  deferredStart=true;const inFlight=f.service.start(clientId,f.admin.id,f.admin.binding);
  f.service.disconnect(f.admin.id);startWait.resolve(json(device));assert.equal((await inFlight).status,'disconnected');assert.equal(f.service.status().userCode,undefined);
  deferredStart=false;await f.service.start(clientId,f.admin.id,f.admin.binding);
  rDelete(f.r,f.admin.binding);assert.equal(f.service.status(f.admin.binding).status,'expired');
  assert.throws(()=>f.service.poll(f.admin.id,f.admin.binding),/different or expired/);assert.equal(f.row().encrypted_tokens,null);f.noSecrets();
 }finally{f.close();}
});
function rDelete(r:Registry,binding:string){r.run('DELETE FROM sessions WHERE token_hash=?',binding);}

test('disconnect and reconnect cannot be overwritten by a deferred token refresh',async()=>{
 const wait=defer<Response>(),entered=defer<void>();let refreshes=0;
 const f=fixture((url,body)=>{
  if(url.endsWith('/device/code'))return json(device);
  if(url.endsWith('/access_token')){if(body.get('grant_type')==='refresh_token'){refreshes++;entered.resolve();return wait.promise;}return json(original);}
  return json(person);
 });
 try{
  await connect(f);
  f.advance(28750000);const refreshing=f.service.accessToken();await entered.promise;
  assert.equal(refreshes,1);
  f.service.disconnect(f.admin.id);await f.service.start(clientId,f.admin.id,f.admin.binding);
  assert.equal(f.row().encrypted_tokens,null);assert.equal(f.service.status(f.admin.binding).status,'pending');
  wait.resolve(json(rotated));assert.equal(await refreshing,null);assert.equal(f.service.status(f.admin.binding).status,'pending');assert.equal(f.row().encrypted_tokens,null);
  f.service.cancel(f.admin.id,f.admin.binding);assert.equal(f.service.status().status,'disconnected');f.noSecrets();
 }finally{f.close();}
});

test('broad scope, wrong token type, non-expiring credentials, malicious device URL and identity rejection fail closed',async()=>{
 for(const bad of [
  {...original,scope:'repo'},
  {...original,access_token:'gho_'+('X'.repeat(36))},
  {...original,refresh_token:undefined},
  {...original,expires_in:undefined},
 ]){
  const f=fixture(url=>url.endsWith('/device/code')?json(device):url.endsWith('/access_token')?json(bad):json(person));
  try{await f.service.start(clientId,f.admin.id,f.admin.binding);f.advance(5000);assert.equal((await f.service.poll(f.admin.id,f.admin.binding)).status,'permission_error');assert.equal(f.row().encrypted_tokens,null);assert.equal(await f.service.accessToken(),null);f.noSecrets();}finally{f.close();}
 }
 const invalid=fixture(()=>json({...device,verification_uri:'https://example.test/device'}));
 try{assert.equal((await invalid.service.start(clientId,invalid.admin.id,invalid.admin.binding)).status,'connection_failed');assert.equal(invalid.service.status().verificationUri,undefined);assert.equal(invalid.row().encrypted_tokens,null);}finally{invalid.close();}
 const denied=fixture(url=>url.endsWith('/device/code')?json(device):url.endsWith('/access_token')?json(original):json({message:original.access_token},403));
 try{await denied.service.start(clientId,denied.admin.id,denied.admin.binding);denied.advance(5000);assert.equal((await denied.service.poll(denied.admin.id,denied.admin.binding)).status,'permission_error');assert.equal(denied.row().encrypted_tokens,null);denied.noSecrets();}finally{denied.close();}
});

test('vault errors and provider-declared expiry never persist credentials or leak raw provider details',async()=>{
 const brokenVault:GitHubAuthorizationVault={async encrypt(){throw new Error(original.access_token);},async decrypt(){throw new Error('not used');}};
 const f=fixture(url=>url.endsWith('/device/code')?json(device):url.endsWith('/access_token')?json(original):json(person),brokenVault);
 try{
  assert.throws(()=>f.service.start(original.access_token,f.admin.id,f.admin.binding),/client ID/);
  await f.service.start(clientId,f.admin.id,f.admin.binding);f.advance(5000);const state=await f.service.poll(f.admin.id,f.admin.binding);
  assert.equal(state.status,'connection_failed');assert.equal(f.row().encrypted_tokens,null);f.noSecrets();
 }finally{f.close();}
 const expired=fixture(url=>url.endsWith('/device/code')?json(device):json({error:'expired_token',error_description:deviceCode}));
 try{await expired.service.start(clientId,expired.admin.id,expired.admin.binding);expired.advance(5000);assert.equal((await expired.service.poll(expired.admin.id,expired.admin.binding)).status,'expired');assert.equal(expired.row().encrypted_tokens,null);expired.noSecrets();}finally{expired.close();}
});

test('actual Windows DPAPI CurrentUser seals disposable tokens and can reopen the encrypted registry record', {skip:process.platform!=='win32'}, async()=>{
 const vault=new WindowsDpapiVault(),secret=JSON.stringify({fixture:'synthetic-only-'+randomUUID()});
 const encrypted=await vault.encrypt(secret);assert.notEqual(encrypted,secret);assert.notEqual(Buffer.from(encrypted,'base64').toString('utf8'),secret);assert.equal(await vault.decrypt(encrypted),secret);
 await assert.rejects(vault.decrypt(randomBytes(64).toString('base64')),/protected credential storage/);
 const f=fixture(url=>url.endsWith('/device/code')?json(device):url.endsWith('/access_token')?json(original):json(person),vault);
 try{
  await connect(f);f.noSecrets();
  const restarted=new GitHubAuthorization(f.r,{...f.options,vault:new WindowsDpapiVault()});
  assert.equal(await restarted.accessToken(),original.access_token);assert.equal(restarted.disconnect(f.admin.id).status,'disconnected');assert.equal(f.row().encrypted_tokens,null);
 }finally{f.close();}
});


test('repository installation permission verification happens before storing both new and rotated credentials',async()=>{
 let permissions:Record<string,string>={metadata:'read',contents:'write'};
 const f=fixture((url,body)=>url.endsWith('/device/code')?json(device):url.endsWith('/access_token')?json(body.get('grant_type')==='refresh_token'?rotated:original):json(person),new TestVault(),()=>permissions);
 try{
  await f.service.start(clientId,f.admin.id,f.admin.binding);f.advance(5000);
  assert.equal((await f.service.poll(f.admin.id,f.admin.binding)).status,'permission_error');assert.equal(f.row().encrypted_tokens,null);f.noSecrets();
  permissions={metadata:'read',contents:'read'};await connect(f);assert.ok(f.row().encrypted_tokens);
  // Permission grants can change upstream; verify them again before sealing a rotation.
  permissions={metadata:'read',contents:'read',issues:'write'};f.advance(28750000);
  assert.equal(await f.service.accessToken(),null);assert.equal(f.service.status().status,'permission_error');assert.equal(f.row().encrypted_tokens,null);f.noSecrets();
  permissions={metadata:'read',contents:'read'};await connect(f);
  assert.equal(f.service.rejectPermissions(f.admin.id).status,'permission_error');assert.equal(f.row().encrypted_tokens,null);
 }finally{f.close();}
});
