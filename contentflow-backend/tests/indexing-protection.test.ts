import {test} from 'node:test';
import assert from 'node:assert/strict';
import {randomUUID} from 'node:crypto';
import {Registry,now} from '../src/database/connection.js';
import {hashPassword} from '../src/security/crypto.js';
import {buildApp} from '../src/app.js';

const origin='http://127.0.0.1:3002';
test('Super Admin emits noindex/nofollow for health, errors, preflight, authentication and protected responses',async()=>{
 const r=new Registry(':memory:');r.migrate();
 const email='indexing-fixture@example.test',password='Fixture-only-long-phrase-29!';
 r.run("INSERT INTO accounts VALUES(?,?,?,'super_admin','active',?)",randomUUID(),email,await hashPassword(password),now());
 const app=await buildApp(r,{path:':memory:',origin,secure:false,port:4002,host:'127.0.0.1',sessionMinutes:60});
 const protectedCheck=(response:{statusCode:number;headers:Record<string,unknown>},status:number)=>{
  assert.equal(response.statusCode,status);assert.equal(response.headers['x-robots-tag'],'noindex, nofollow');
 };
 try{
  protectedCheck(await app.inject('/api/health'),200);
  protectedCheck(await app.inject('/api/dashboard'),401);
  protectedCheck(await app.inject('/api/unknown-indexing-fixture'),404);
  protectedCheck(await app.inject('/sitemap.xml'),404);
  protectedCheck(await app.inject({method:'OPTIONS',url:'/api/auth/login',headers:{origin,'access-control-request-method':'POST'}}),204);
  protectedCheck(await app.inject({method:'POST',url:'/api/auth/login',headers:{origin:'http://fixture-untrusted.example'},payload:{email,password}}),403);
  protectedCheck(await app.inject({method:'POST',url:'/api/auth/login',headers:{origin},payload:{}}),400);
  protectedCheck(await app.inject({method:'POST',url:'/api/auth/login',headers:{origin},payload:{email,password:'wrong'}}),401);
  const robots=await app.inject('/robots.txt');protectedCheck(robots,200);
  assert.match(String(robots.headers['content-type']),/^text\/plain/);
  assert.match(robots.body,/^User-agent: \*\r?\nAllow: \//i);
  assert.doesNotMatch(robots.body,/Disallow: \/|Sitemap:/i);
  const login=await app.inject({method:'POST',url:'/api/auth/login',headers:{origin},payload:{email,password}});
  protectedCheck(login,200);
  const cookie=String(login.headers['set-cookie']).split(';')[0]!,csrf=login.json().csrf;
  protectedCheck(await app.inject({url:'/api/dashboard',headers:{cookie}}),200);
  protectedCheck(await app.inject({method:'POST',url:'/api/auth/logout',headers:{origin,cookie,'x-csrf-token':csrf}}),200);
  protectedCheck(await app.inject({url:'/api/dashboard',headers:{cookie}}),401);
 }finally{await app.close();r.close()}
});