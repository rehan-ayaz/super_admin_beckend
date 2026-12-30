import {test} from 'node:test';
import assert from 'node:assert/strict';
import {randomUUID} from 'node:crypto';
import {Registry,now} from '../src/database/connection.js';
import {hashPassword} from '../src/security/crypto.js';
import {buildApp} from '../src/app.js';
const origin='http://127.0.0.1:3002';
test('managed job persists validated steps, fails closed for missing template, and retry preserves identity',async()=>{
 if(process.platform!=='win32')return;
 const r=new Registry(':memory:');r.migrate();
 const actor=randomUUID(),password='test-'+randomUUID();r.run("INSERT INTO accounts VALUES(?,?,?,'super_admin','active',?)",actor,'fixture@example.test',await hashPassword(password),now());
 const app=await buildApp(r,{path:':memory:',origin,secure:false,port:4002,host:'127.0.0.1',sessionMinutes:60,masterRoot:'Z:/nonexistent-test-template',demoPgConfig:undefined,pgAdminPath:undefined});
 try{
  const login=await app.inject({method:'POST',url:'/api/auth/login',headers:{origin},payload:{email:'fixture@example.test',password}});assert.equal(login.statusCode,200);
  const headers={origin,cookie:String(login.headers['set-cookie']).split(';')[0]!,'x-csrf-token':login.json().csrf,'idempotency-key':randomUUID()};
  const body={name:'Test managed',slug:'test-managed',ownerEmail:'owner@example.test',demo:false};
  const submit=()=>app.inject({method:'POST',url:'/api/websites',headers,payload:body});
  const x=await submit();assert.equal(x.statusCode,201);assert.equal((await submit()).statusCode,200);
  const id=x.json().id,job=x.json().jobId;
  const wait=async()=>{for(let i=0;i<100;i++){const j=r.one('SELECT * FROM provisioning_jobs WHERE id=?',job);if(j?.status==='failed')return j;await new Promise(resolve=>setTimeout(resolve,20));}throw Error('Test worker did not fail');};
  const first=await wait();assert.equal(first.step,'validation');assert.equal(first.retryable,1);const before=r.one('SELECT site_id FROM managed_sites WHERE website_id=?',id)?.site_id;
  const detail=(await app.inject({url:'/api/websites/'+id,headers})).json();assert.equal(detail.steps.length,11);assert.equal(detail.steps[0].status,'failed');assert.equal(detail.steps.slice(1).every((s:{status:string})=>s.status==='pending'),true);assert.equal(detail.managed.preview_url,null);
  assert.equal((await app.inject({method:'POST',url:'/api/websites/'+id+'/owner-credential',headers})).statusCode,409);
  assert.equal((await app.inject({method:'POST',url:'/api/jobs/'+job+'/retry',headers})).statusCode,200);const second=await wait();assert.equal(second.attempts,2);assert.equal(r.one('SELECT site_id FROM managed_sites WHERE website_id=?',id)?.site_id,before);assert.equal(r.all('SELECT * FROM websites').length,1);
 }finally{await app.close();r.close();}
});
