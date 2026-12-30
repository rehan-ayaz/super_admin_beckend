import {test} from 'node:test';
import assert from 'node:assert/strict';
import {randomUUID} from 'node:crypto';
import {Registry,now} from '../src/database/connection.js';
import {createSubmittedWebsite,localSlug} from '../src/modules/websites/website.service.js';
import {submittedCreateSchema} from '../src/schemas/website.schema.js';
import {hashPassword,verifyMasterPassword} from '../src/security/crypto.js';
import {MasterProvisioner} from '../src/modules/websites/master-provisioner.js';
import {buildApp} from '../src/app.js';

const origin='http://127.0.0.1:3002',pw='Fixture!Long-Cedar-729',otherPw='Other!Long-Moon-437';
const body={name:'Rehan Ayaz',ownerEmail:'tenant-fixture@example.test',administratorUsername:'SiteAdmin_1',administratorPassword:pw};
const source='Z:/contentflow-missing-submitted-fixture-template'; // nonexistent: never writes a real managed site
async function waitFailed(r:Registry,jobId:string){
 for(let i=0;i<150;i++){
  const j=r.one('SELECT status,attempts,error_code FROM provisioning_jobs WHERE id=?',jobId);
  if(j?.status==='failed')return j;await new Promise(resolve=>setTimeout(resolve,25));
 }
 throw Error('Fixture job did not fail as expected');
}
test('submitted schema enforces Strong password, normalized username/email and safe Unicode titles/slugs',()=>{
 const v=submittedCreateSchema.parse({...body,ownerEmail:'  Tenant-Fixture@Example.Test  ',administratorUsername:' SiteAdmin_1 '});
 assert.equal(v.ownerEmail,'tenant-fixture@example.test');assert.equal(v.administratorUsername,'siteadmin_1');
 for(const password of ['password123','short','a'.repeat(129),'moderate1password'])assert.equal(submittedCreateSchema.safeParse({...body,administratorPassword:password}).success,false);
 for(const username of ['a','name@example.test','--foo','x y'])assert.equal(submittedCreateSchema.safeParse({...body,administratorUsername:username}).success,false);
 for(const name of ['Bad / Title','<script>danger','   ','x'])assert.equal(submittedCreateSchema.safeParse({...body,name}).success,false);
 assert.equal(submittedCreateSchema.safeParse({...body,name:'Café & News'}).success,true);
 assert.equal(localSlug('Rehan Ayaz'),'rehanayaz');assert.equal(localSlug('Café & News'),'cafenews');
 assert.equal(localSlug('123 News'),'site123news');assert.equal(localSlug('你好'),'site');
 assert.equal(localSlug('1234567890'.repeat(6)).length,63);
 assert.match(localSlug('s'+'a'.repeat(24)),/^site-/);
});
test('atomic unique slug allocation and idempotency use master-compatible salted verifier, never password in request hash',async()=>{
 const r=new Registry(':memory:');r.migrate();const actor=randomUUID();r.run("INSERT INTO accounts VALUES(?,?,NULL,'super_admin','active',?)",actor,'fixture-admin@example.test',now());
 const master=new MasterProvisioner(r,source),register=(id:string,jobId:string)=>master.register(id,jobId);
 try{
  const key=randomUUID(),parsed=submittedCreateSchema.parse(body);
  const first=await createSubmittedWebsite(r,actor,key,parsed,register);
  const replay=await createSubmittedWebsite(r,actor,key,parsed,register);
  assert.equal(first.slug,'rehanayaz');assert.equal(replay.id,first.id);assert.equal(replay.duplicate,true);
  await assert.rejects(createSubmittedWebsite(r,actor,key,{...parsed,administratorPassword:otherPw},register),/Request key already used/);
  await assert.rejects(createSubmittedWebsite(r,actor,key,{...parsed,name:'Other Website'},register),/Request key already used/);
  const [second,third]=await Promise.all([createSubmittedWebsite(r,actor,randomUUID(),parsed,register),createSubmittedWebsite(r,actor,randomUUID(),{...parsed,administratorPassword:otherPw},register)]);
  assert.deepEqual([second.slug,third.slug].sort(),['rehanayaz-2','rehanayaz-3']);
  const stored=r.one('SELECT username,password_hash,verified_at FROM submitted_site_admins WHERE website_id=?',first.id)!;
  assert.equal(stored.username,'siteadmin_1');assert.match(String(stored.password_hash),/^scrypt-v2:[a-f0-9]{32}:[a-f0-9]{128}$/);
  assert.equal(await verifyMasterPassword(pw,String(stored.password_hash)),true);assert.equal(await verifyMasterPassword(otherPw,String(stored.password_hash)),false);
  assert.equal(stored.verified_at,null);
  const requestHashes=r.all('SELECT request_hash FROM provisioning_jobs').map(x=>x.request_hash);
  assert.equal(new Set(requestHashes).size,1,'idempotency request fingerprint excludes raw password');
  const all=JSON.stringify(['accounts','websites','website_config','provisioning_jobs','submitted_site_admins','managed_sites','audit_logs','errors'].flatMap(table=>r.all('SELECT * FROM '+table)));
  for(const raw of [pw,otherPw])assert.ok(!all.includes(raw),'raw password must not persist');
 }finally{await master.close();r.close()}
});
test('managed HTTP create returns actual slug and safe detail; failed job demands valid re-entry; submitted secrets cannot be revealed',async()=>{
 if(process.platform!=='win32')return;
 const r=new Registry(':memory:');r.migrate();const actor=randomUUID(),adminPassword='Fixture-Registry-Auth-729!';r.run("INSERT INTO accounts VALUES(?,?,?,'super_admin','active',?)",actor,'fixture-admin@example.test',await hashPassword(adminPassword),now());
 const app=await buildApp(r,{path:':memory:',origin,secure:false,port:4002,host:'127.0.0.1',sessionMinutes:60,masterRoot:source,localStagingDomain:'localhost'});
 try{
  const login=await app.inject({method:'POST',url:'/api/auth/login',headers:{origin},payload:{email:'fixture-admin@example.test',password:adminPassword}});
  assert.equal(login.statusCode,200);const headers={origin,cookie:String(login.headers['set-cookie']).split(';')[0]!,'x-csrf-token':login.json().csrf};
  const create=(payload:object,key=randomUUID())=>app.inject({method:'POST',url:'/api/websites',headers:{...headers,'idempotency-key':key},payload});
  assert.equal((await create({...body,administratorPassword:'weak'})).statusCode,400);
  const key=randomUUID(),out=await create(body,key);assert.equal(out.statusCode,201,out.body);
  const {id,jobId,slug}=out.json();assert.equal(slug,'rehanayaz');
  assert.ok(!out.body.includes(pw));assert.equal((await create(body,key)).statusCode,200);
  const failed=await waitFailed(r,jobId);assert.equal(failed.attempts,1);
  const detail=await app.inject({url:'/api/websites/'+id,headers});assert.equal(detail.statusCode,200);
  assert.equal(detail.json().managed.credential_mode,'submitted');assert.equal(detail.json().managed.administrator_username,'siteadmin_1');
  assert.equal(detail.json().managed.password_reentry_required,true);assert.equal(detail.json().managed.preview_url,null);
  assert.ok(!detail.body.includes(pw));assert.ok(!detail.body.includes('scrypt-v2:'));
  assert.equal((await app.inject({method:'POST',url:'/api/websites/'+id+'/owner-credential',headers})).statusCode,409);
  const retry=(payload?:object)=>app.inject({method:'POST',url:'/api/jobs/'+jobId+'/retry',headers,...(payload?{payload}:{})});
  assert.equal((await retry()).statusCode,409);assert.equal((await retry({administratorPassword:otherPw})).statusCode,409);
  assert.equal((await retry({administratorPassword:pw})).statusCode,200);
  const secondFailure=await waitFailed(r,jobId);assert.equal(secondFailure.attempts,2);
  assert.equal(r.all('SELECT * FROM websites').length,1);
  assert.ok(!JSON.stringify(r.all('SELECT * FROM errors')).includes(pw));assert.ok(!JSON.stringify(r.all('SELECT * FROM audit_logs')).includes(pw));
 }finally{await app.close();r.close()}
});
test('interrupted queued job without transient password fails before allocating infrastructure and can never be marked active',async()=>{
 if(process.platform!=='win32')return;
 const r=new Registry(':memory:');r.migrate();const actor=randomUUID();r.run("INSERT INTO accounts VALUES(?,?,NULL,'super_admin','active',?)",actor,'fixture-admin@example.test',now());
 const master=new MasterProvisioner(r,source);
 try{
  const created=await createSubmittedWebsite(r,actor,randomUUID(),submittedCreateSchema.parse(body),(id,jobId)=>master.register(id,jobId));
  master.init();const failed=await waitFailed(r,created.jobId);
  assert.equal(failed.error_code,'OWNER_PASSWORD_REENTRY_REQUIRED');
  assert.equal(r.one('SELECT port_base,preview_url FROM managed_sites WHERE website_id=?',created.id)?.port_base,null);
  assert.equal(r.one('SELECT status FROM websites WHERE id=?',created.id)?.status,'failed');
  await assert.rejects(master.retry(created.jobId,actor),/Re-enter the original administrator password/);
 }finally{await master.close();r.close()}
});
