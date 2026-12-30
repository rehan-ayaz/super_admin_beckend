import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readGitHub,isReleaseTag,parseGitHubOrigin,type GitHubReadOptions} from '../src/modules/updates/github.js';

const backendCommit='a'.repeat(40),frontendCommit='b'.repeat(40),oldCommit='c'.repeat(40);
const fixtureToken='github_pat_fixture_only_secret_0123456789';
const originReader=async(path:string)=>path.endsWith('frontend')?'https://github.com/fixture-owner/frontend.git':'git@github.com:fixture-owner/backend.git';
const release=(tag:string,extra:Record<string,unknown>={})=>({tag_name:tag,name:'Fixture release '+tag,body:'<script>unsafe()</script>Ready. '+fixtureToken,published_at:'2026-01-02T12:00:00Z',draft:false,prerelease:false,...extra});
const tag=(name:string,sha:string)=>({name,commit:{sha}});
function fixtures(overrides:Partial<GitHubReadOptions>={}){
 const calls:{path:string;authorization:string|null}[]=[];
 const fetcher:typeof fetch=async(input,init)=>{
  const url=new URL(String(input));assert.equal(url.protocol,'https:');assert.equal(url.hostname,'api.github.com');
  assert.equal(init?.method,'GET');assert.equal(init.redirect,'error');
  const headers=new Headers(init.headers);calls.push({path:url.pathname,authorization:headers.get('authorization')});
  const front=url.pathname.includes('/frontend');
  const sha=front?frontendCommit:backendCommit;
  const path=url.pathname.split('/').at(-1);
  const data=path==='branches'?[tag('main',sha)]:path==='tags'?[tag('v2.0.0',sha),tag('v1.0.0',oldCommit),tag('v3.0.0',sha),tag('v4.0.0',sha),tag('v5.0.0',sha),tag('v01.2.3',sha)]:
   path==='releases'?[release('v2.0.0'),release('v1.0.0'),release('v3.0.0',front?{draft:true}:{}),release('v4.0.0',front?{prerelease:true}:{}),...(front?[]:[release('v5.0.0')]),release('v01.2.3')]:
   {default_branch:'main'};
  return new Response(JSON.stringify(data),{status:200});
 };
 return {calls,options:{fetch:fetcher,token:fixtureToken,approvedTags:['v2.0.0'],originReader,lsRemoteReader:async()=>{throw new Error('fixture Git unavailable')},...overrides}};
}
test('read-only GitHub metadata correlates both published releases, exact tag commits and explicit approvals',async()=>{
 const {calls,options}=fixtures();const data=await readGitHub('fixture-root',options);
 assert.equal(data.status,'ready');assert.equal(data.authMode,'token');assert.equal(data.repositories.length,2);
 assert.deepEqual(data.releases.map(r=>[r.tag,r.approved]),[['v2.0.0',true],['v1.0.0',false]]);
 assert.equal(data.releases[0]!.backendCommit,backendCommit);assert.equal(data.releases[0]!.frontendCommit,frontendCommit);
 assert.ok(data.releases[0]!.notes.backend.includes('Ready.'));
 assert.ok(!JSON.stringify(data).includes(fixtureToken));assert.ok(!JSON.stringify(data).includes('<script>'));
 assert.equal(calls.length,8);assert.ok(calls.every(c=>c.authorization==='Bearer '+fixtureToken));
});
test('no token uses anonymous GET only; no configured tags are approved implicitly',async()=>{
 const {calls,options}=fixtures({token:'',approvedTags:[]});const data=await readGitHub('fixture-root',options);
 assert.equal(data.status,'ready');assert.equal(data.authMode,'anonymous');
 assert.ok(calls.every(c=>c.authorization===null));assert.ok(data.releases.every(x=>!x.approved));
});
test('private/unavailable repo, invalid token and rate limits fail closed without response/secret leakage',async()=>{
 for(const [status,headers,code] of [[401,{},'authentication'],[403,{},'forbidden'],[403,{'x-ratelimit-remaining':'0'},'rate-limited'],[429,{},'rate-limited'],[404,{},'repository-unavailable']] as const){
  const {options}=fixtures({fetch:async()=>new Response('Sensitive remote detail: '+fixtureToken,{status,headers})});
  const data=await readGitHub('fixture-root',options);assert.equal(data.status,'blocked');assert.equal(data.releases.length,0);
  assert.ok(data.repositories.every(x=>x.error?.code===code));assert.ok(!JSON.stringify(data).includes(fixtureToken));
 }
});
test('unsupported origin never reaches fetch, and one unavailable repo never yields deployment candidates',async()=>{
 const {calls,options}=fixtures({originReader:async(path)=>path.endsWith('backend')?'https://ghp_secret@github.com/fixture-owner/backend.git':'https://github.com/fixture-owner/frontend.git'});
 const data=await readGitHub('fixture-root',options);assert.equal(data.status,'partial');assert.equal(data.repositories[0].error?.code,'invalid-origin');
 assert.equal(data.releases.length,0);assert.equal(calls.length,4);assert.ok(calls.every(x=>x.path.includes('/frontend')));
});
test('malformed tag SHA is rejected instead of trusting a mutable branch or tag target',async()=>{
 const {options}=fixtures({fetch:async(input)=>{
  const path=new URL(String(input)).pathname;
  return new Response(JSON.stringify(path.endsWith('/tags')?[tag('v2.0.0','main')]:path.endsWith('/branches')?[tag('main',backendCommit)]:path.endsWith('/releases')?[release('v2.0.0')]:{default_branch:'main'}),{status:200});
 }});
 const data=await readGitHub('fixture-root',options);assert.equal(data.status,'blocked');assert.equal(data.releases.length,0);
 assert.ok(data.repositories.every(x=>x.error?.code==='metadata-invalid'));
});
test('release tag approval uses strict vX.Y.Z without leading zeros or suffixes',()=>{
 for(const v of ['v0.0.0','v1.2.3','v10.20.30'])assert.ok(isReleaseTag(v));
 for(const v of ['1.2.3','v01.2.3','v1.2.3-rc.1','v1.2.3+build','V1.2.3','refs/tags/v1.2.3','v1.2','v1.2.3\n'])assert.equal(isReleaseTag(v),false);
});

test('origin parser accepts only credential-free GitHub origins and returns safe components',()=>{
 assert.deepEqual(parseGitHubOrigin('https://github.com/fixture-owner/example.git'),{owner:'fixture-owner',repo:'example'});
 assert.deepEqual(parseGitHubOrigin('git@github.com:fixture-owner/example.git'),{owner:'fixture-owner',repo:'example'});
 assert.deepEqual(parseGitHubOrigin('ssh://git@github.com/fixture-owner/example'),{owner:'fixture-owner',repo:'example'});
 for(const origin of ['http://github.com/fixture-owner/example','https://token@github.com/fixture-owner/example','https://github.com.evil.test/fixture-owner/example','https://github.com/fixture-owner/../private','https://github.com/fixture-owner/example?token=secret','https://github.com:443/fixture-owner/example','https://github.com/fixture-owner/..','file:///fixture-owner/example'])assert.equal(parseGitHubOrigin(origin),null);
});
test('pagination is complete and a version present only on a later tag page is paired by immutable SHA',async()=>{
 const {options}=fixtures({fetch:async(input)=>{
  const url=new URL(String(input));const path=url.pathname;const sha=path.includes('/frontend')?frontendCommit:backendCommit;
  let data:unknown={default_branch:'main'};
  if(path.endsWith('/branches'))data=[tag('main',sha)];
  if(path.endsWith('/tags'))data=url.searchParams.get('page')==='1'?Array.from({length:100},(_,i)=>tag('fixture-'+i,oldCommit)):[tag('v2.0.0',sha)];
  if(path.endsWith('/releases'))data=[release('v2.0.0')];
  return new Response(JSON.stringify(data),{status:200});
 }});
 const data=await readGitHub('fixture-root',options);assert.equal(data.status,'ready');
 assert.ok(data.repositories.every(x=>x.tags.length===101));assert.equal(data.releases.length,1);assert.equal(data.releases[0]!.backendCommit,backendCommit);assert.equal(data.releases[0]!.frontendCommit,frontendCommit);
});

test('private repos fall back to Git ref metadata but never approve or publish release candidates', async()=>{
 const seen:string[]=[];
 const {options}=fixtures({token:'',fetch:async()=>new Response('',{status:404}),lsRemoteReader:async (path,location)=>{
  seen.push(location.repo);
  const sha=path.endsWith('frontend')?frontendCommit:backendCommit;
  return ['ref: refs/heads/main\tHEAD',sha+'\tHEAD',sha+'\trefs/heads/main',oldCommit+'\trefs/tags/v2.0.0',sha+'\trefs/tags/v2.0.0^{}',''].join('\n');
 }});
 const result=await readGitHub('fixture-root',options);
 assert.equal(result.status,'partial');assert.equal(result.gitCredentialFallback,true);assert.equal(result.releases.length,0);
 assert.deepEqual(seen.sort(),['backend','frontend']);assert.ok(result.repositories.every(x=>x.status==='partial'&&x.defaultBranch==='main'&&x.metadataSource==='git-ls-remote'&&x.releases.length===0&&x.error?.code==='repository-unavailable'));
 assert.equal(result.repositories[0].tags[0]?.commit,backendCommit);assert.equal(result.repositories[1].tags[0]?.commit,frontendCommit);
});
test('malformed Git metadata, invalid origin and invalid REST token remain blocked; no fallback approval',async()=>{
 const {options}=fixtures({fetch:async()=>new Response('',{status:404}),lsRemoteReader:async()=> 'not-a-valid-git-ref\trefs/tags/v2.0.0\n'});
 const data=await readGitHub('fixture-root',options);assert.equal(data.status,'blocked');assert.equal(data.gitCredentialFallback,false);assert.equal(data.releases.length,0);
 let queried=0;
 const unauthorized=await readGitHub('fixture-root',{...options,fetch:async()=>new Response('',{status:401}),lsRemoteReader:async()=>{queried++;return ''}});
 assert.equal(unauthorized.status,'blocked');assert.equal(queried,0);
});
