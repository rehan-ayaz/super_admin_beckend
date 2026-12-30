import {test} from 'node:test';
import assert from 'node:assert/strict';
import {randomUUID} from 'node:crypto';
import {Registry,now} from '../src/database/connection.js';
import {hashPassword} from '../src/security/crypto.js';
import {buildApp} from '../src/app.js';
import {createSchema,createWebsite,provision} from '../src/modules/websites/website.service.js';
import {MasterProvisioner} from '../src/modules/websites/master-provisioner.js';

const origin='http://127.0.0.1:3002',password='Disposable-Registry-Record!819';
async function fixture(){
 const r=new Registry(':memory:');r.migrate();
 const actor=randomUUID(),viewerId=randomUUID(),hash=await hashPassword(password);
 r.run("INSERT INTO accounts VALUES(?,?,?,'super_admin','active',?)",actor,'admin-fixture@example.test',hash,now());
 r.run("INSERT INTO accounts VALUES(?,?,?,'viewer','active',?)",viewerId,'viewer-fixture@example.test',hash,now());
 const app=await buildApp(r,{path:':memory:',origin,secure:false,port:4002,host:'127.0.0.1',sessionMinutes:60});
 const login=async(email:string)=>{
  const x=await app.inject({method:'POST',url:'/api/auth/login',headers:{origin},payload:{email,password}});
  assert.equal(x.statusCode,200);return {origin,cookie:String(x.headers['set-cookie']).split(';')[0]!,'x-csrf-token':String(x.json().csrf)};
 };
 const headers=await login('admin-fixture@example.test');
 const remove=(table:string,payload:unknown,auth:Record<string,string>=headers)=>app.inject({method:'POST',url:'/api/records/'+table+'/delete',headers:auth,payload});
 const makeOwner=(email:string)=>{
  const id=randomUUID();r.run("INSERT INTO accounts VALUES(?,?,NULL,'owner','invited',?)",id,email,now());return id;
 };
 const create=(slug:string,options:{managed?:boolean;hostname?:string;active?:boolean;demo?:boolean}={})=>{
  const master=new MasterProvisioner(r,'Z:/never-run-record-deletion-fixture');
  const body=createSchema.parse({name:'Fixture '+slug,slug,ownerEmail:slug+'@example.test',...(options.hostname?{hostname:options.hostname}:{})});
  const x=createWebsite(r,actor,randomUUID(),body,options.managed?(id,job)=>master.register(id,job):undefined);
  if(!options.managed)provision(r,x.jobId,actor);
  if(options.active)r.run("UPDATE websites SET status='active' WHERE id=?",x.id);
  if(options.demo)r.run('INSERT INTO demo_sites VALUES(?,?,?)',x.id,'example-blog',now());
  return {...x,ownerId:String(r.one('SELECT owner_id FROM websites WHERE id=?',x.id)?.owner_id),domainId:String(r.one('SELECT id FROM domains WHERE website_id=?',x.id)?.id),databaseId:String(r.one('SELECT id FROM databases WHERE website_id=?',x.id)?.id)};
 };
 return {r,app,actor,headers,login,remove,makeOwner,create,close:async()=>{await app.close();r.close()}};
}
test('record delete requires super_admin, origin, valid CSRF and explicit all confirmation',async()=>{
 const f=await fixture();try{
  const id=randomUUID();f.r.run('INSERT INTO errors VALUES(?,?,?,?,?)',id,'fixture-request','FIXTURE','/fixture',now());
  assert.equal((await f.remove('errors',{ids:[id]},{origin})).statusCode,401);
  const viewer=await f.login('viewer-fixture@example.test');assert.equal((await f.remove('errors',{ids:[id]},viewer)).statusCode,403);
  assert.equal((await f.remove('errors',{ids:[id]},{...f.headers,'x-csrf-token':'invalid'})).statusCode,403);
  assert.equal((await f.remove('errors',{ids:[id]},{...f.headers,origin:'http://fixture.invalid'})).statusCode,403);
  for(const bad of [{all:true},{all:true,confirm:'delete all'},{ids:[]},{ids:[id],all:true,confirm:'DELETE ALL'},{ids:['not-an-id']}])assert.equal((await f.remove('errors',bad)).statusCode,400);
  assert.equal((await f.remove('accounts',{ids:[id]})).statusCode,400);
  assert.ok(f.r.one('SELECT id FROM errors WHERE id=?',id));
 }finally{await f.close()}
});
test('selected and confirmed all activity/error deletion count exact records and retain count-only audit trail',async()=>{
 const f=await fixture();try{
  const ids=[randomUUID(),randomUUID(),randomUUID()];
  for(const id of ids)f.r.run('INSERT INTO audit_logs VALUES(?,?,?,?,?,?,?)',id,f.actor,'fixture.action',null,'success','private fixture content',now());
  const selected=await f.remove('activity',{ids:[ids[0],ids[0],ids[1]]});
  assert.equal(selected.statusCode,200);assert.equal(selected.json().deleted,2);assert.equal(selected.json().matched,2);assert.equal(selected.json().auditRecorded,true);
  assert.ok(!f.r.one('SELECT id FROM audit_logs WHERE id=?',ids[0]!));assert.ok(f.r.one('SELECT id FROM audit_logs WHERE id=?',ids[2]!));
  const activityCount=Number(f.r.one('SELECT COUNT(*) AS n FROM audit_logs')?.n);
  const all=await f.remove('activity',{all:true,confirm:'DELETE ALL'});assert.equal(all.statusCode,200);assert.equal(all.json().deleted,activityCount);
  const remaining=f.r.all('SELECT action,detail FROM audit_logs');assert.equal(remaining.length,1);assert.equal(remaining[0]!.action,'records.activity.delete');assert.ok(!JSON.stringify(remaining).includes('private fixture content'));
  const errorIds=[randomUUID(),randomUUID()];
  for(const id of errorIds)f.r.run('INSERT INTO errors VALUES(?,?,?,?,?)',id,'fixture-request','FIXTURE','/fixture',now());
  const missing=await f.remove('errors',{ids:[errorIds[0],randomUUID()]});assert.equal(missing.statusCode,404);
  assert.ok(f.r.one('SELECT id FROM errors WHERE id=?',errorIds[0]!));
  const one=await f.remove('errors',{ids:[errorIds[0]]});assert.equal(one.statusCode,200);assert.equal(one.json().deleted,1);
  assert.ok(f.r.one('SELECT id FROM errors WHERE id=?',errorIds[1]!));
  const errorCount=Number(f.r.one('SELECT COUNT(*) AS n FROM errors')?.n);
  const cleared=await f.remove('errors',{all:true,confirm:'DELETE ALL'});assert.equal(cleared.statusCode,200);assert.equal(cleared.json().deleted,errorCount);
  assert.equal(f.r.all('SELECT * FROM errors').length,0);
  assert.equal(f.r.one("SELECT action FROM audit_logs WHERE action='records.errors.delete'")?.action,'records.errors.delete');
 }finally{await f.close()}
});
test('mixed safe, managed, active and demo websites are atomic blockers; safe standalone aggregate preserves owner',async()=>{
 const f=await fixture();try{
  const safe=f.create('safe-fixture'),managed=f.create('managed-fixture',{managed:true}),active=f.create('active-fixture',{active:true}),demo=f.create('demo-fixture',{demo:true});
  const mixed=await f.remove('websites',{ids:[safe.id,managed.id,active.id,demo.id]});
  assert.equal(mixed.statusCode,409);assert.equal(mixed.json().deleted,0);assert.equal(mixed.json().blocked,3);assert.ok(f.r.one('SELECT id FROM websites WHERE id=?',safe.id));
  const all=await f.remove('websites',{all:true,confirm:'DELETE ALL'});assert.equal(all.statusCode,409);assert.equal(all.json().deleted,0);assert.equal(f.r.all('SELECT * FROM websites').length,4);
  const removed=await f.remove('websites',{ids:[safe.id]});assert.equal(removed.statusCode,200);assert.equal(removed.json().deleted,1);
  for(const table of ['domains','databases','website_config','provisioning_jobs'])assert.equal(f.r.one('SELECT 1 FROM '+table+' WHERE website_id=?',safe.id),undefined);
  assert.ok(f.r.one('SELECT id FROM accounts WHERE id=?',safe.ownerId));assert.ok(f.r.one('SELECT website_id FROM managed_sites WHERE website_id=?',managed.id));
  assert.equal(f.r.all('PRAGMA foreign_key_check').length,0);
 }finally{await f.close()}
});
test('domain/database deletion is metadata-only reset and protected managed/verified/ready resources block bulk changes',async()=>{
 const f=await fixture();try{
  const safe=f.create('metadata-fixture',{hostname:'fixture.example.test'}),managed=f.create('managed-metadata',{managed:true});
  f.r.run("UPDATE databases SET provider='neon',reference='metadata-only-reference',status='pending' WHERE id=?",safe.databaseId);
  const blockedSite=await f.remove('websites',{ids:[safe.id]});assert.equal(blockedSite.statusCode,409);
  const mixed=await f.remove('domains',{ids:[safe.domainId,managed.domainId]});assert.equal(mixed.statusCode,409);assert.equal(mixed.json().reset,0);
  assert.equal(f.r.one('SELECT hostname FROM domains WHERE id=?',safe.domainId)?.hostname,'fixture.example.test');
  const domain=await f.remove('domains',{ids:[safe.domainId]});assert.equal(domain.statusCode,200);assert.equal(domain.json().deleted,0);assert.equal(domain.json().reset,1);
  assert.equal(f.r.one('SELECT hostname FROM domains WHERE id=?',safe.domainId)?.hostname,null);
  assert.equal(f.r.one('SELECT status FROM domains WHERE id=?',safe.domainId)?.status,'not_configured');
  f.r.run("UPDATE databases SET provider='postgresql',reference='protected-test-ref',status='ready' WHERE id=?",managed.databaseId);
  const mixedDb=await f.remove('databases',{all:true,confirm:'DELETE ALL'});assert.equal(mixedDb.statusCode,409);assert.equal(mixedDb.json().reset,0);
  const reset=await f.remove('databases',{ids:[safe.databaseId]});assert.equal(reset.statusCode,200);assert.equal(reset.json().deleted,0);assert.equal(reset.json().reset,1);
  assert.deepEqual({...f.r.one('SELECT provider,reference,status FROM databases WHERE id=?',safe.databaseId)},{provider:'unconfigured',reference:null,status:'not_configured'});
  assert.equal(f.r.one('SELECT reference FROM databases WHERE id=?',managed.databaseId)?.reference,'protected-test-ref');
  const verified=f.create('verified-domain',{hostname:'verified.example.test'});f.r.run("UPDATE domains SET status='verified' WHERE id=?",verified.domainId);
  assert.equal((await f.remove('domains',{ids:[verified.domainId]})).statusCode,409);
  const ready=f.create('ready-database');f.r.run("UPDATE databases SET provider='postgresql',status='ready',reference='protected' WHERE id=?",ready.databaseId);
  assert.equal((await f.remove('databases',{ids:[ready.databaseId]})).statusCode,409);
  assert.equal((await f.remove('websites',{ids:[safe.id]})).statusCode,200);
 }finally{await f.close()}
});
test('owner identity deletion only when standalone; dependent owners, audit actor, super administrator remain untouched',async()=>{
 const f=await fixture();try{
  const free=f.makeOwner('standalone-fixture@example.test'),site=f.create('owned-fixture'),historical=f.makeOwner('history-fixture@example.test');
  f.r.audit(historical,'fixture.history',null);
  assert.equal((await f.remove('owners',{ids:[f.actor]})).statusCode,404);
  const mixed=await f.remove('owners',{ids:[free,site.ownerId,historical]});assert.equal(mixed.statusCode,409);assert.equal(mixed.json().blocked,2);assert.equal(mixed.json().deleted,0);
  const all=await f.remove('owners',{all:true,confirm:'DELETE ALL'});assert.equal(all.statusCode,409);
  assert.ok(f.r.one('SELECT id FROM accounts WHERE id=?',free));
  const removed=await f.remove('owners',{ids:[free]});assert.equal(removed.statusCode,200);assert.equal(removed.json().deleted,1);
  assert.ok(!f.r.one('SELECT id FROM accounts WHERE id=?',free));assert.ok(f.r.one('SELECT id FROM accounts WHERE id=?',f.actor));
  assert.ok(f.r.one('SELECT id FROM accounts WHERE id=?',historical));assert.ok(f.r.one('SELECT id FROM websites WHERE id=?',site.id));
  assert.equal(f.r.all('PRAGMA foreign_key_check').length,0);
 }finally{await f.close()}
});
