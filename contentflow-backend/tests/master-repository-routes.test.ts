import {test} from 'node:test';
import assert from 'node:assert/strict';
import {randomUUID,randomBytes,createCipheriv,createDecipheriv} from 'node:crypto';
import {Registry,now} from '../src/database/connection.js';
import {hashPassword} from '../src/security/crypto.js';
import {buildApp} from '../src/app.js';
import {MasterRepositoryManager} from '../src/routes/master-repository.js';
import type {GitHubRepositoryDetails,GitHubRepositorySummary,GitHubConnection,GitHubReadOptions} from '../src/modules/updates/github.js';
const origin='http://127.0.0.1:3002',password='fixture-long-password-repo!';
const urls={backend:'https://github.com/fixture/backend',frontend:'https://github.com/fixture/frontend'};
const client='Iv23FixturePublicClient',secretAccess='ghu_fixture_access_token_never_exposed',secretRefresh='ghr_fixture_refresh_token_never_exposed',device='A0b1C2d3E4f5G6h7I8j9K0l1M2n3O4p5Q6r7S8t9';
function summary(url:string,visibility:'private'|'public'='private'):GitHubRepositorySummary{
 const fullName=url.replace('https://github.com/','');return {name:fullName.split('/')[1]!,fullName,url,visibility,defaultBranch:'main'};
}
const accessible=[summary(urls.backend),summary(urls.frontend)];
test('reselecting the same local GitHub origins after disconnect restores references only',async()=>{
 const r=new Registry(':memory:');r.migrate();
 const admin=randomUUID();
 r.run("INSERT INTO accounts VALUES(?,?,NULL,'super_admin','active',?)",admin,'admin@example.test',now());
 const calls:string[]=[];
 const manager=new MasterRepositoryManager(r,{path:':memory:',origin,secure:false,host:'127.0.0.1',port:4002,sessionMinutes:60},{
  masterRootOverride:'fixture-master',
  localOrigin:async kind=>urls[kind],
  details:async url=>({...details(url),status:'blocked',branches:[],latestCommit:null,error:{code:'repository-unavailable',message:'No REST access'}}),
  localReferences:async(_path,url)=>{calls.push(url);return {branches:details(url).branches,tags:[],defaultBranch:'main'}}
 });
 try{
  await manager.disconnect(admin,'');
  assert.equal((await manager.refresh('')).mode,'disconnected');
  const selected=await manager.select('frontend',urls.frontend,'');
  assert.equal(selected.repositories[1]?.status,'partial');
  assert.equal(selected.repositories[1]?.metadataSource,'git-ls-remote');
  assert.equal(selected.repositories[1]?.latestCommit,'a'.repeat(40));
  assert.equal(selected.authorization.status,'disconnected');
  assert.deepEqual(calls,[urls.frontend]);
  await manager.select('backend',urls.backend,'');
  const both=await manager.refresh('');
  assert.ok(both.localSourcesMatch);
  assert.ok(both.repositories.every(repo=>repo.status==='partial'&&repo.releases.length===0));
  const other=await manager.select('frontend','https://github.com/fixture/other','');
  assert.equal(other.repositories[1]?.status,'blocked');
  assert.equal(calls.length,4);
  const context=await manager.versionContext();
  assert.equal(context.originsMatch,false);
  await assert.rejects(context.readOptions.lsRemoteReader!('fixture-master/blog-cms-frontend',{owner:'fixture',repo:'other'},''),/unavailable/);
 }finally{r.close()}
});
function details(url:string):GitHubRepositoryDetails{return {...summary(url,url.includes('/public')?'public':'private'),status:'ready',branches:[{name:'main',commit:'a'.repeat(40)}],tags:[],releases:[],latestCommit:'a'.repeat(40)}}
function fixtureVault(){
 const key=randomBytes(32);
 return {async encrypt(text:string){const nonce=randomBytes(12);const cipher=createCipheriv('aes-256-gcm',key,nonce);const encrypted=Buffer.concat([cipher.update(text,'utf8'),cipher.final()]);return Buffer.concat([nonce,cipher.getAuthTag(),encrypted]).toString('base64')},async decrypt(value:string){const raw=Buffer.from(value,'base64');const dec=createDecipheriv('aes-256-gcm',key,raw.subarray(0,12));dec.setAuthTag(raw.subarray(12,28));return Buffer.concat([dec.update(raw.subarray(28)),dec.final()]).toString('utf8')}};
}
const connection:GitHubConnection={status:'ready',authMode:'token',repositories:[{kind:'backend',status:'ready',defaultBranch:'main',branches:[],tags:[],releases:[]},{kind:'frontend',status:'ready',defaultBranch:'main',branches:[],tags:[],releases:[]}],releases:[{tag:'v1.0.0',name:'Fixture tag',approved:true,backendCommit:'a'.repeat(40),frontendCommit:'b'.repeat(40),publishedAt:'2026-12-29T00:00:00Z',notes:{backend:'fixture',frontend:'fixture'}}]};
test('authenticated device UI endpoints, private selection, version reuse, source mismatch and local disconnect',async()=>{
 const r=new Registry(':memory:');r.migrate();
 const admin=randomUUID(),viewer=randomUUID(),hash=await hashPassword(password);
 r.run("INSERT INTO accounts VALUES(?,?,?,'super_admin','active',?)",admin,'admin@example.test',hash,now());r.run("INSERT INTO accounts VALUES(?,?,?,'viewer','active',?)",viewer,'viewer@example.test',hash,now());
 let clock=Date.now(),polls=0,detailCalls=0,versionCalls:GitHubReadOptions[]=[];
 const fakeFetch:typeof fetch=async (input,init)=>{
  const url=new URL(typeof input==='string'?input:input instanceof URL?input.href:input.url);
  const reply=(body:unknown,status=200)=>new Response(JSON.stringify(body),{status,headers:{'content-type':'application/json'}});
  assert.ok(['github.com','api.github.com'].includes(url.hostname));assert.notEqual(init?.redirect,'follow');
  if(url.pathname==='/login/device/code'){assert.equal(init?.method,'POST');return reply({device_code:device,user_code:'ABCD-EFGH',verification_uri:'https://github.com/login/device',expires_in:900,interval:5})}
  if(url.pathname==='/login/oauth/access_token'){polls++;return polls===1?reply({error:'authorization_pending'}):reply({access_token:secretAccess,refresh_token:secretRefresh,expires_in:28800,refresh_token_expires_in:15897600,scope:'',token_type:'bearer'})}
  if(url.pathname==='/user')return reply({id:123,login:'fixture-admin'});
  if(url.pathname==='/user/installations')return reply({total_count:1,installations:[{id:9,suspended_at:null,permissions:{metadata:'read',contents:'read'}}]});
  if(url.pathname==='/user/installations/9/repositories')return reply({total_count:2,repositories:accessible.map((x,i)=>({id:i+10,name:x.name,full_name:x.fullName,html_url:x.url,visibility:'private',private:true,default_branch:'main',permissions:{pull:true}}))});
  throw Error('Unexpected fake endpoint');
 };
 const app=await buildApp(r,{path:':memory:',origin,secure:false,host:'127.0.0.1',port:4002,sessionMinutes:60},
 {masterRootOverride:'Z:/nonexistent-fixture-master',approvedTags:['v1.0.0'],read:async(_root,options)=>{versionCalls.push(options??{});return {...connection,releases:connection.releases.map(x=>({...x,approved:options?.approvedTags?.includes(x.tag)??false}))}}},
 {masterRootOverride:'Z:/nonexistent-fixture-master',authOptions:{fetch:fakeFetch,vault:fixtureVault(),clock:()=>clock},localOrigin:async kind=>urls[kind],list:async(token)=>{assert.equal(token,secretAccess);return {status:'ready',repositories:accessible}},details:async(url,token)=>{detailCalls++;if(url.includes('/private-denied'))return {...details(url),status:'blocked',error:{code:'forbidden',message:'Fixture permissions denied'}};if(!url.includes('/public'))assert.equal(token,secretAccess);return details(url)}});
 try{
  const api=(url:string,headers:Record<string,string>,payload?:unknown)=>app.inject({method:'POST',url:'/api/master-repository'+url,headers,payload:payload??{}});
  const login=async email=>{const x=await app.inject({method:'POST',url:'/api/auth/login',headers:{origin},payload:{email,password}});assert.equal(x.statusCode,200);return {origin,cookie:String(x.headers['set-cookie']).split(';')[0]!,'x-csrf-token':x.json().csrf}};
  assert.equal((await app.inject('/api/master-repository')).statusCode,401);
  const a=await login('admin@example.test'),b=await login('admin@example.test'),v=await login('viewer@example.test');
  assert.equal((await app.inject({url:'/api/master-repository',headers:v})).statusCode,200);
  assert.equal((await app.inject({url:'/api/master-repository/repositories',headers:v})).statusCode,403);
  for(const endpoint of ['/connect','/poll','/select','/test','/refresh','/disconnect'])assert.equal((await api(endpoint,v)).statusCode,403);
  assert.equal((await api('/connect',{origin,cookie:a.cookie},{clientId:client})).statusCode,403);
  const initial=(await app.inject({url:'/api/master-repository',headers:a})).json();assert.equal(initial.mode,'local');assert.equal(initial.authorization.status,'disconnected');assert.equal(initial.repositories.length,2);
  const start=await api('/connect',a,{clientId:client});assert.equal(start.statusCode,200);assert.equal(start.json().status,'pending');assert.equal(start.json().userCode,'ABCD-EFGH');assert.ok(!start.body.includes(device));assert.ok(!(await app.inject({url:'/api/master-repository',headers:b})).body.includes('ABCD-EFGH'));
  assert.equal((await api('/poll',b)).statusCode,403);
  const early=await api('/poll',a);assert.equal(early.json().status,'pending');assert.equal(polls,0);
  clock+=5000;assert.equal((await api('/poll',a)).json().status,'pending');clock+=5000;
  const connected=await api('/poll',a);assert.equal(connected.statusCode,200);assert.equal(connected.json().status,'connected');
  for(const secret of [secretAccess,secretRefresh,device]){assert.ok(!connected.body.includes(secret));assert.ok(!JSON.stringify(r.all('SELECT * FROM github_authorization')).includes(secret));}
  const listing=await app.inject({url:'/api/master-repository/repositories',headers:a});assert.equal(listing.statusCode,200);assert.equal(listing.json().repositories.length,2);assert.ok(!listing.body.includes(secretAccess));
  for(const kind of ['backend','frontend'] as const){const x=await api('/select',a,{kind,url:urls[kind]});assert.equal(x.statusCode,200);assert.equal(x.json().mode,'managed');}
  const check=await app.inject({method:'POST',url:'/api/updates/check',headers:a,payload:{}});assert.equal(check.statusCode,200);assert.equal(check.json().latestApproved,'v1.0.0');assert.equal(versionCalls[0]?.token,secretAccess);
  const verified=await api('/test',a,{kind:'backend'});assert.equal(verified.statusCode,200);assert.equal(verified.json().repositories.find(x=>x.kind==='backend').status,'ready');
  assert.equal((await api('/refresh',a)).statusCode,200);assert.ok(detailCalls>=5);
  assert.equal((await api('/select',a,{kind:'backend',url:'http://127.0.0.1:5555/internal'})).statusCode,400);
  const publicChoice=await api('/select',a,{kind:'frontend',url:'https://github.com/fixture/public-frontend'});assert.equal(publicChoice.statusCode,200);assert.equal(publicChoice.json().localSourcesMatch,false);
  const mismatched=await app.inject({method:'POST',url:'/api/updates/check',headers:a,payload:{}});assert.equal(mismatched.statusCode,200);assert.equal(mismatched.json().latestApproved,null);
  const denied=await api('/select',a,{kind:'backend',url:'https://github.com/fixture/private-denied'});assert.equal(denied.statusCode,200);assert.equal(denied.json().repositories.find(x=>x.kind==='backend').status,'blocked');
  const disconnected=await api('/disconnect',a);assert.equal(disconnected.statusCode,200);assert.equal(disconnected.json().authorization.status,'disconnected');assert.equal(disconnected.json().mode,'disconnected');
  assert.equal(r.one('SELECT encrypted_tokens FROM github_authorization')!.encrypted_tokens,null);assert.equal(r.one('SELECT COUNT(*) AS n FROM master_repository_slots')!.n,0);
  assert.equal((await app.inject({method:'POST',url:'/api/updates/check',headers:a,payload:{}})).statusCode,409);assert.equal((await app.inject({url:'/api/updates',headers:a})).json().connection.status,'disconnected');
  assert.equal(r.one('SELECT COUNT(*) AS n FROM websites')!.n,0);assert.equal(r.one('SELECT COUNT(*) AS n FROM version_deployments')!.n,0);
  const logs=JSON.stringify([...r.all('SELECT * FROM audit_logs'),...r.all('SELECT * FROM errors')]);for(const secret of [secretAccess,secretRefresh,device])assert.ok(!logs.includes(secret));
 }finally{await app.close();r.close()}
});
