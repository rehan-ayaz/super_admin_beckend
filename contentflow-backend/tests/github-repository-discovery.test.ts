import {test} from 'node:test';
import assert from 'node:assert/strict';
import {listAccessibleRepositories,repositoryDetails} from '../src/modules/updates/github.js';

const token='ghu_fixture_app_user_token_0123456789';
const sha='c'.repeat(40);
const installation=(id:number,permissions:Record<string,string>={metadata:'read',contents:'read'},suspended_at:string|null=null)=>({id,permissions,suspended_at});
const repository=(name:string,privateRepo=true,pull=true)=>({name,full_name:'fixture-team/'+name,private:privateRepo,visibility:privateRepo?'private':'public',default_branch:'main',permissions:{pull}});
const page=(key:'installations'|'repositories',values:unknown[],total=values.length)=>({total_count:total,[key]:values});
const ok=(value:unknown)=>new Response(JSON.stringify(value),{status:200});
const notFound=()=>new Response('fixture private metadata', {status:404});
const refs=(name:string)=>({name,commit:{sha}});
type Call={path:string;auth:string|null;page:number;method?:string};
function mocked(handler:(call:Call)=>Response|Promise<Response>){
 const calls:Call[]=[];
 const fetch:typeof globalThis.fetch=async(input,init)=>{
  const u=new URL(String(input));assert.equal(u.origin,'https://api.github.com');assert.equal(init?.redirect,'error');assert.equal(init?.method,'GET');
  const call={path:u.pathname,auth:new Headers(init.headers).get('authorization'),page:Number(u.searchParams.get('page')??1),method:init.method};
  calls.push(call);return await handler(call);
 };
 return {calls,fetch};
}
function assertNoToken(value:unknown){assert.ok(!JSON.stringify(value).includes(token))}

test('authorized App listing validates read permissions, filters pull access, deduplicates installations and repositories',async()=>{
 const {calls,fetch}=mocked(c=>{
  assert.equal(c.auth,'Bearer '+token);
  if(c.path==='/user/installations')return ok(page('installations',[installation(1),installation(2),installation(1),installation(3,{contents:'write'},'2026-01-01')]));
  if(c.path==='/user/installations/1/repositories')return ok(page('repositories',[repository('private-cms'),repository('hidden',true,false)]));
  if(c.path==='/user/installations/2/repositories')return ok(page('repositories',[repository('private-cms'),repository('public-cms',false)]));
  throw Error('Unexpected request');
 });
 const data=await listAccessibleRepositories(token,{fetch});
 assert.equal(data.status,'ready');assert.deepEqual(data.repositories.map(x=>x.fullName),['fixture-team/private-cms','fixture-team/public-cms']);
 assert.equal(data.repositories[0]?.url,'https://github.com/fixture-team/private-cms');
 assert.equal(calls.length,3);assertNoToken(data);
});
test('write/admin/extraneous App grant is rejected before any repository listing',async()=>{
 for(const permissions of [{metadata:'read',contents:'write'},{metadata:'read',contents:'read',administration:'write'},{metadata:'read',contents:'read',issues:'read'},{contents:'read'}]){
  const {calls,fetch}=mocked(()=>ok(page('installations',[installation(1,permissions as Record<string,string>)])));
  const data=await listAccessibleRepositories(token,{fetch});
  assert.equal(data.status,'blocked');assert.equal(data.error?.code,'forbidden');assert.equal(data.repositories.length,0);assert.equal(calls.length,1);assertNoToken(data);
 }
 const {calls,fetch}=mocked(()=>{throw Error('must not call')});
 assert.equal((await listAccessibleRepositories('',{fetch})).error?.code,'authentication');assert.equal(calls.length,0);
});
test('installation repository lists honor wrapped pagination and enforce bounded metadata limits',async()=>{
 const {fetch}=mocked(c=>{
  if(c.path==='/user/installations')return ok(page('installations',[installation(1)]));
  return ok(page('repositories',c.page===1?Array.from({length:100},(_,i)=>repository('repo-'+i)):[repository('repo-100')],101));
 });
 const data=await listAccessibleRepositories(token,{fetch});assert.equal(data.status,'ready');assert.equal(data.repositories.length,101);
 const huge=mocked(()=>ok(page('installations',[installation(1)],2001)));
 const blocked=await listAccessibleRepositories(token,{fetch:huge.fetch});assert.equal(blocked.status,'blocked');assert.equal(blocked.error?.code,'metadata-limit');assert.equal(huge.calls.length,1);
});
test('private repository details require exact authorized pull listing before any token-bearing repository read',async()=>{
 const {calls,fetch}=mocked(c=>{
  if(c.path==='/repos/fixture-team/private-cms'&&!c.auth)return notFound();
  if(c.path==='/user/installations')return ok(page('installations',[installation(1)]));
  if(c.path==='/user/installations/1/repositories')return ok(page('repositories',[repository('private-cms',true,false),repository('other')]));
  throw Error('Unauthorized repository request');
 });
 const data=await repositoryDetails('https://github.com/fixture-team/private-cms',token,{fetch});
 assert.equal(data.status,'blocked');assert.equal(data.error?.code,'forbidden');assert.equal(data.visibility,null);assert.equal(data.latestCommit,null);
 assert.ok(!calls.some(c=>c.path.startsWith('/repos/')&&c.auth));assertNoToken(data);
});
test('authorized private repository details read exact branches/tags/releases and default immutable commit',async()=>{
 const {calls,fetch}=mocked(c=>{
  if(c.path==='/repos/fixture-team/private-cms'&&!c.auth)return notFound();
  assert.equal(c.auth,'Bearer '+token);
  if(c.path==='/user/installations')return ok(page('installations',[installation(1)]));
  if(c.path==='/user/installations/1/repositories')return ok(page('repositories',[repository('private-cms')]));
  if(c.path==='/repos/fixture-team/private-cms')return ok(repository('private-cms'));
  if(c.path.endsWith('/branches'))return ok([refs('main')]);
  if(c.path.endsWith('/tags'))return ok([refs('v1.2.3')]);
  if(c.path.endsWith('/releases'))return ok([{tag_name:'v1.2.3',name:'Release',body:'<script>unsafe()</script>Notes '+token,draft:false,prerelease:false,published_at:'2026-01-01T00:00:00Z'}]);
  throw Error('Unexpected request');
 });
 const data=await repositoryDetails('https://github.com/fixture-team/private-cms.git',token,{fetch});
 assert.equal(data.status,'ready');assert.equal(data.visibility,'private');assert.equal(data.latestCommit,sha);assert.equal(data.branches[0]?.name,'main');assert.equal(data.tags[0]?.commit,sha);assert.equal(data.releases[0]?.tag,'v1.2.3');
 assert.ok(data.releases[0]?.notes.includes('Notes'));assert.ok(!JSON.stringify(data).includes('<script>'));assertNoToken(data);
 assert.equal(calls[0]?.auth,null);assert.equal(calls.filter(c=>c.auth).length,6);
});
test('public metadata remains anonymous even with App connection, and failed ref read is partial',async()=>{
 const {calls,fetch}=mocked(c=>{
  assert.equal(c.auth,null);
  if(c.path==='/repos/fixture-team/public-cms')return ok(repository('public-cms',false));
  if(c.path.endsWith('/branches'))return ok([refs('main')]);
  if(c.path.endsWith('/tags')||c.path.endsWith('/releases'))return ok([]);
  throw Error('Unexpected request');
 });
 const data=await repositoryDetails('https://github.com/fixture-team/public-cms',token,{fetch});
 assert.equal(data.status,'ready');assert.equal(data.visibility,'public');assert.equal(data.latestCommit,sha);assert.equal(calls.length,4);assertNoToken(data);
 const bad=mocked(c=>c.path==='/repos/fixture-team/public-cms'?ok(repository('public-cms',false)):new Response(token,{status:429}));
 const partial=await repositoryDetails('https://github.com/fixture-team/public-cms','',{fetch:bad.fetch});
 assert.equal(partial.status,'partial');assert.equal(partial.error?.code,'rate-limited');assert.equal(partial.latestCommit,null);assertNoToken(partial);
});
test('arbitrary host, path traversal, raw credentials or metadata identity mismatch is denied',async()=>{
 const {calls,fetch}=mocked(()=>{throw Error('unexpected network')});
 for(const url of ['https://evil.example/fixture-team/private-cms','https://github.com/fixture-team/../private-cms','https://secret@github.com/fixture-team/private-cms','http://github.com/fixture-team/private-cms'])assert.equal((await repositoryDetails(url,token,{fetch})).error?.code,'invalid-origin');
 assert.equal(calls.length,0);
 const mismatch=mocked(()=>ok(repository('different',false)));
 assert.equal((await repositoryDetails('https://github.com/fixture-team/public-cms',token,{fetch:mismatch.fetch})).error?.code,'metadata-invalid');
 assert.equal(mismatch.calls.length,1);
});
