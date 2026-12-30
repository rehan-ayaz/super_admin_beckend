import {test} from 'node:test';
import assert from 'node:assert/strict';
import {randomUUID} from 'node:crypto';
import {buildApp} from '../src/app.js';
import {Registry,now} from '../src/database/connection.js';
import {digest,hashPassword} from '../src/security/crypto.js';
import {issueAdminRecovery} from '../src/security/admin-password-recovery.js';

const origin='https://admin.example.test';
const email='admin@example.test';
const oldPassword='Old-credential-92!';
const password='Fresh-credential-81!';

async function fixture(failDelivery=false){
 const r=new Registry(':memory:');
 r.migrate();
 const id=randomUUID();
 r.run("INSERT INTO accounts VALUES(?,?,?,'super_admin','active',?)",id,email,await hashPassword(oldPassword),now());
 const messages:{to:string;subject:string;text:string}[]=[];
 const app=await buildApp(r,{path:':memory:',origin,secure:true,port:4002,host:'127.0.0.1',sessionMinutes:60},{},{},
  async(to,subject,text)=>{
   messages.push({to,subject,text});
   if(failDelivery)throw Error('Test SMTP rejection');
  });
 const post=(path:string,payload:object)=>app.inject({method:'POST',url:'/api/auth/'+path,headers:{origin},payload});
 const request=(address=email)=>post('forgot-password',{email:address});
 const reset=(token:string,value=password)=>post('reset-password',{token,password:value});
 const link=()=>new URL(messages.at(-1)!.text.match(/https:\/\/\S+/)![0]);
 return {r,app,request,reset,post,messages,link,close:async()=>{await app.close();r.close()}};
}

test('email recovery hides account existence, validates the password and revokes all sessions exactly once',async()=>{
 const f=await fixture();
 try{
  const login=async(value:string)=>f.post('login',{email,password:value});
  for(let i=0;i<2;i++)assert.equal((await login(oldPassword)).statusCode,200);
  const unknown=await f.request('unknown@example.test');
  assert.equal(f.messages.length,0);
  const sent=await f.request(email.toUpperCase());
  assert.equal(sent.statusCode,202);
  assert.equal(sent.body,unknown.body);
  assert.equal(f.messages[0]?.to,email);
  const link=f.link(),token=link.hash.slice(1);
  assert.equal(link.origin,origin);
  assert.equal(link.pathname,'/reset-password');
  assert.equal(link.search,'');
  assert.match(token,/^[A-Za-z0-9_-]{43}$/);
  assert.ok(!sent.body.includes(token));
  const row=f.r.one('SELECT * FROM admin_password_recovery_tokens')!;
  assert.equal(row.token_hash,digest('email:'+token));
  assert.equal(Number(row.expires_at)-Number(row.created_at),900000);
  for(const weak of ['short','onlylowercaseletters','Password12345678!','Aaaaaaaa7777777!']){
   assert.equal((await f.reset(token,weak)).statusCode,400);
  }
  assert.equal(f.r.all('SELECT * FROM sessions').length,2);
  const results=await Promise.all([f.reset(token),f.reset(token)]);
  assert.deepEqual(results.map(x=>x.statusCode).sort(),[200,400]);
  assert.equal(f.r.all('SELECT * FROM sessions').length,0);
  assert.equal(f.messages.length,2);
  assert.equal(f.messages[1]?.to,email);
  assert.match(f.messages[1]!.subject,/password was changed/);
  assert.ok(!f.messages[1]!.text.includes(token));
  assert.equal((await login(oldPassword)).statusCode,401);
  assert.equal((await login(password)).statusCode,200);
  const logs=JSON.stringify(f.r.all('SELECT * FROM audit_logs'));
  for(const secret of [token,password,oldPassword])assert.ok(!logs.includes(secret));
 }finally{await f.close()}
});

test('expired and operator tokens fail, and request throttling does not reveal the account',async()=>{
 const f=await fixture();
 try{
  const operator=issueAdminRecovery(f.r,email);
  assert.equal((await f.reset(operator)).statusCode,400);
  await f.request();
  const expired=f.link().hash.slice(1);
  f.r.run('UPDATE admin_password_recovery_tokens SET created_at=?,expires_at=? WHERE token_hash=?',Date.now()-10000,Date.now()-1,digest('email:'+expired));
  assert.equal((await f.reset(expired)).statusCode,400);
  const first=await f.request();
  const previous=f.link().hash.slice(1);
  await f.request();
  assert.equal((await f.reset(previous)).statusCode,400);
  assert.equal((await f.request()).body,first.body);
  assert.equal(f.messages.length,3);
  for(let i=0;i<6;i++)await f.request();
  assert.equal((await f.request()).statusCode,429);
  assert.equal((await f.app.inject({method:'POST',url:'/api/auth/forgot-password',headers:{origin:'https://other.test'},payload:{email}})).statusCode,403);
 }finally{await f.close()}
});

test('failed delivery revokes the unused token without disclosing SMTP errors',async()=>{
 const f=await fixture(true);
 try{
  const response=await f.request();
  assert.equal(response.statusCode,202);
  assert.ok(!response.body.includes('SMTP'));
  assert.equal((await f.reset(f.link().hash.slice(1))).statusCode,400);
  assert.ok(f.r.one('SELECT revoked_at FROM admin_password_recovery_tokens')?.revoked_at);
 }finally{await f.close()}
});
