import {test} from 'node:test';
import assert from 'node:assert/strict';
import {randomUUID} from 'node:crypto';
import {Registry,now} from '../src/database/connection.js';
import {hashPassword,digest,token,sessionCsrf,verifyPassword} from '../src/security/crypto.js';
import {expireSessions} from '../src/security/permissions.js';
import {buildApp} from '../src/app.js';

const origin='http://127.0.0.1:3002',adminEmail='fixture-admin@example.test',password='Fixture-long-phrase-29!';
async function fixture(secure=false){
 const r=new Registry(':memory:');r.migrate();
 const admin=randomUUID(),viewer=randomUUID(),owner=randomUUID(),disabled=randomUUID(),hash=await hashPassword(password);
 for(const [id,email,role,state] of [[admin,adminEmail,'super_admin','active'],[viewer,'fixture-viewer@example.test','viewer','active'],[owner,'fixture-owner@example.test','owner','active'],[disabled,'fixture-disabled@example.test','super_admin','disabled']] as const)r.run('INSERT INTO accounts VALUES(?,?,?,?,?,?)',id,email,hash,role,state,now());
 const siteOrigin=secure?'https://admin.example.test':origin;
 const app=await buildApp(r,{path:':memory:',origin:siteOrigin,secure,port:4002,host:'127.0.0.1',sessionMinutes:1});
 const login=(email=adminEmail,pw=password,prior?:string,ip='127.0.0.1')=>app.inject({method:'POST',url:'/api/auth/login',remoteAddress:ip,headers:{origin:siteOrigin,...(prior?{cookie:prior}:{})},payload:{email,password:pw}});
 const cookie=(response:Awaited<ReturnType<typeof login>>)=>String(response.headers['set-cookie']).split(';')[0]!;
 const auth=(response:Awaited<ReturnType<typeof login>>)=>({origin:siteOrigin,cookie:cookie(response),'x-csrf-token':response.json().csrf});
 return {r,app,admin,viewer,owner,disabled,siteOrigin,login,cookie,auth,close:async()=>{await app.close();r.close()}};
}
test('an owner and a platform administrator can share an email without sharing credentials',async()=>{
 const f=await fixture();
 try{
  const ownerPassword='Owner-only-credential-27!';
  f.r.run('UPDATE accounts SET email=?,password_hash=? WHERE id=?',adminEmail,await hashPassword(ownerPassword),f.owner);
  assert.equal((await f.login(adminEmail,ownerPassword)).statusCode,401);
  const result=await f.login();
  assert.equal(result.statusCode,200);
  assert.equal(result.json().user.id,f.admin);
  assert.throws(()=>f.r.run('UPDATE accounts SET email=? WHERE id=?',adminEmail,f.viewer));
  assert.equal(f.r.one('SELECT role FROM accounts WHERE id=?',f.owner)?.role,'owner');
 }finally{await f.close()}
});
test('scrypt salts, verification, secure cookie flags and no raw session/CSRF persisted',async()=>{
 const f=await fixture(true);try{
  const before=String(f.r.one('SELECT password_hash FROM accounts WHERE id=?',f.admin)!.password_hash);
  assert.match(before,/^scrypt-v1:[0-9a-f]{32}:[0-9a-f]{128}$/);assert.notEqual(await hashPassword(password),before);
  assert.equal(await verifyPassword(password,before),true);assert.equal(await verifyPassword('wrong',before),false);assert.equal(await verifyPassword(password,null),false);
  const login=await f.login();assert.equal(login.statusCode,200);
  const cookieHeader=String(login.headers['set-cookie']);assert.match(cookieHeader,/^__Host-cf_super_session=/);assert.match(cookieHeader,/; HttpOnly/i);assert.match(cookieHeader,/; Secure/i);assert.match(cookieHeader,/; SameSite=Strict/i);assert.match(cookieHeader,/; Path=\//i);assert.match(cookieHeader,/Max-Age=60/i);assert.doesNotMatch(cookieHeader,/Domain=/i);
  const raw=f.cookie(login).split('=')[1]!,csrf=login.json().csrf;
  const row=f.r.one('SELECT token_hash,csrf_hash FROM sessions')!;assert.equal(row.token_hash,digest(raw));assert.equal(row.csrf_hash,digest(csrf));assert.equal(csrf,sessionCsrf(raw));assert.notEqual(raw,csrf);
  assert.ok(!JSON.stringify(row).includes(raw)&&!JSON.stringify(row).includes(csrf));
  assert.equal(login.headers['cache-control'],'no-store');
 }finally{await f.close()}
});
test('login rotates presented session, stable per-session CSRF across tabs, logout revokes',async()=>{
 const f=await fixture();try{
  const first=await f.login('  FIXTURE-ADMIN@example.test  ');assert.equal(first.statusCode,200);
  assert.match(String(first.headers['set-cookie']),/^cf_super_session=/);assert.doesNotMatch(String(first.headers['set-cookie']),/; Secure/i);
  const a=f.auth(first),secondTab=()=>f.app.inject({method:'POST',url:'/api/auth/csrf',headers:{origin,cookie:a.cookie}});
  const t1=await secondTab(),t2=await secondTab();assert.equal(t1.json().csrf,a['x-csrf-token']);assert.equal(t2.json().csrf,t1.json().csrf);
  // Another login on a different browser session is not revoked by rotation.
  const other=await f.login();assert.equal(other.statusCode,200);const second=await f.login(adminEmail,password,a.cookie);assert.equal(second.statusCode,200);
  assert.notEqual(f.cookie(second),a.cookie);assert.notEqual(second.json().csrf,a['x-csrf-token']);
  assert.equal((await f.app.inject({url:'/api/dashboard',headers:a})).statusCode,401);
  assert.equal((await f.app.inject({url:'/api/dashboard',headers:f.auth(other)})).statusCode,200);
  const current=f.auth(second);assert.equal((await f.app.inject({url:'/api/dashboard',headers:current})).statusCode,200);
  const bad=await f.app.inject({method:'POST',url:'/api/auth/logout',headers:{...current,'x-csrf-token':a['x-csrf-token']}});assert.equal(bad.statusCode,403);
  const logout=await f.app.inject({method:'POST',url:'/api/auth/logout',headers:current});assert.equal(logout.statusCode,200);assert.match(String(logout.headers['set-cookie']),/Max-Age=0|Expires=Thu, 01 Jan 1970/i);
  assert.equal((await f.app.inject({url:'/api/dashboard',headers:current})).statusCode,401);
  assert.equal(f.r.one("SELECT count(*) AS n FROM audit_logs WHERE action='auth.session_rotated'")!.n,1);
  assert.equal(f.r.one("SELECT count(*) AS n FROM audit_logs WHERE action='auth.logout'")!.n,1);
  assert.equal(f.r.one("SELECT count(*) AS n FROM audit_logs WHERE action='auth.csrf_denied'")!.n,1);
 }finally{await f.close()}
});
test('expired/disabled sessions revoked with exactly one audit; timer cleanup helper',async()=>{
 const f=await fixture();try{
  const a=f.auth(await f.login());f.r.run('UPDATE sessions SET expires_at=0');
  assert.equal((await f.app.inject({url:'/api/dashboard',headers:a})).statusCode,401);assert.equal((await f.app.inject({url:'/api/dashboard',headers:a})).statusCode,401);
  assert.equal(f.r.one('SELECT count(*) AS n FROM sessions')!.n,0);assert.equal(f.r.one("SELECT count(*) AS n FROM audit_logs WHERE action='auth.session_expired'")!.n,1);
  const b=f.auth(await f.login());f.r.run('UPDATE sessions SET expires_at=0');assert.equal(expireSessions(f.r),1);assert.equal(expireSessions(f.r),0);assert.equal((await f.app.inject({url:'/api/dashboard',headers:b})).statusCode,401);
  const c=f.auth(await f.login());f.r.run("UPDATE accounts SET status='disabled' WHERE id=?",f.admin);assert.equal((await f.app.inject({url:'/api/dashboard',headers:c})).statusCode,401);
  assert.equal(f.r.one("SELECT count(*) AS n FROM audit_logs WHERE action='auth.session_revoked'")!.n,1);
 }finally{await f.close()}
});
test('persistent account and network brute-force throttles with Retry-After and safe logs',async()=>{
 const f=await fixture();try{
  const invalid='dummy-wrong-password';for(let i=0;i<5;i++){const x=await f.login('unknown@example.test',invalid);assert.equal(x.statusCode,401);assert.equal(x.json().message,'Invalid credentials');}
  for(let i=0;i<2;i++){const x=await f.login('UNKNOWN@example.test',invalid);assert.equal(x.statusCode,429);assert.ok(Number(x.headers['retry-after'])>0);}
  assert.equal(f.r.one("SELECT count(*) AS n FROM audit_logs WHERE action='auth.login_throttled'")!.n,1);
  for(let i=0;i<5;i++)assert.equal((await f.login('unknown-'+i+'@example.test',invalid)).statusCode,401);
  const network=await f.login(adminEmail,password);assert.equal(network.statusCode,429);assert.ok(Number(network.headers['retry-after'])>0);
  assert.equal(f.r.one("SELECT count(*) AS n FROM audit_logs WHERE action='auth.login_throttled'")!.n,2);
  // Only the fixture clock/window is expired, never a real account's throttle.
  f.r.run('UPDATE rate_windows SET reset_at=0');assert.equal((await f.login()).statusCode,200);
  assert.equal(f.r.one('SELECT count(*) AS n FROM rate_windows WHERE key=?','login:account:'+digest(adminEmail))!.n,0);
  const logs=JSON.stringify([...f.r.all('SELECT * FROM audit_logs'),...f.r.all('SELECT * FROM errors'),...f.r.all('SELECT * FROM rate_windows')]);
  for(const secret of [password,invalid,'unknown@example.test'])assert.ok(!logs.includes(secret));
 }finally{await f.close()}
});
test('all private routes reject anonymous sessions; viewer reads but cannot mutate; owner login denied',async()=>{
 const f=await fixture();try{
  const id=randomUUID();
  const reads=['/api/dashboard','/api/websites','/api/websites/'+id,'/api/owners','/api/domains','/api/databases','/api/settings','/api/activity','/api/errors','/api/demo-sites'];
  for(const url of reads)assert.equal((await f.app.inject(url)).statusCode,401,url);
  const writes=[['POST','/api/websites'],['POST','/api/jobs/'+id+'/retry'],['POST','/api/websites/'+id+'/owner-credential'],['PATCH','/api/websites/'+id+'/status'],['PATCH','/api/owners/'+id],['POST','/api/owners/'+id+'/invite'],['PATCH','/api/domains/'+id],['PATCH','/api/databases/'+id],['PATCH','/api/settings']] as const;
  for(const [method,url] of writes)assert.equal((await f.app.inject({method,url,headers:{origin},payload:{}})).statusCode,401,url);
  assert.equal((await f.login('fixture-owner@example.test')).statusCode,401);assert.equal((await f.login('fixture-disabled@example.test')).statusCode,401);
  const viewerLogin=await f.login('fixture-viewer@example.test');assert.equal(viewerLogin.statusCode,200);const v=f.auth(viewerLogin);
  assert.equal((await f.app.inject({url:'/api/dashboard',headers:v})).statusCode,200);
  for(const [method,url] of writes)assert.equal((await f.app.inject({method,url,headers:v,payload:{}})).statusCode,403,url);
  const raw=token(),csrf=sessionCsrf(raw);f.r.run('INSERT INTO sessions VALUES(?,?,?,?)',digest(raw),f.owner,Date.now()+60000,digest(csrf));
  assert.equal((await f.app.inject({url:'/api/dashboard',headers:{cookie:'cf_super_session='+raw}})).statusCode,403);
  const a=f.auth(await f.login());assert.equal((await f.app.inject({method:'PATCH',url:'/api/settings',headers:{...a,origin:'http://foreign.example'},payload:{}})).statusCode,403);
  assert.equal((await f.app.inject({method:'PATCH',url:'/api/settings',headers:{origin,cookie:a.cookie},payload:{}})).statusCode,403);
  assert.equal((await f.app.inject({method:'POST',url:'/api/auth/login',headers:{origin},payload:{email:'bad',password:'x',extra:'ignored'}})).statusCode,400);
 }finally{await f.close()}
});
