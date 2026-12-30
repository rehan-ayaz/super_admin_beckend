import {test} from 'node:test';import assert from 'node:assert/strict';import {mkdtempSync,renameSync,rmSync} from 'node:fs';import {tmpdir} from 'node:os';import {join} from 'node:path';import {DatabaseSync} from 'node:sqlite';import {randomUUID} from 'node:crypto';import {Registry,now} from '../src/database/connection.js';import {hashPassword} from '../src/security/crypto.js';import {seedDemoSites} from '../src/modules/websites/demo-fixtures.js';import {buildApp} from '../src/app.js';
test('shared demo API, fixture identity and isolation, idempotency, admin access and failure closed',async()=>{
 const dir=mkdtempSync(join(tmpdir(),'cf-demo-')),path=join(dir,'registry.sqlite'),r=new Registry(path),origin='http://127.0.0.1:3002',actor=randomUUID();
 r.migrate();r.run("INSERT INTO accounts VALUES(?,?,?,'super_admin','active',?)",actor,'fixture@example.test',await hashPassword('test-only-password-123'),now());
 const app=await buildApp(r,{path,origin,secure:false,port:4002,host:'127.0.0.1',sessionMinutes:60});
 try{
 seedDemoSites(r,path,actor);seedDemoSites(r,path,actor);assert.equal(r.all('SELECT * FROM demo_sites').length,2);assert.equal(r.all('SELECT * FROM websites').length,2);
 const a=(await app.inject('/api/demo/example-blog')).json(),b=(await app.inject('/api/demo/tech-journal')).json();assert.equal(a.settings.name,'Example Blog');assert.equal(b.settings.name,'Tech Journal');assert.notEqual(a.settings.color,b.settings.color);assert.notEqual(a.websiteId,b.websiteId);assert.ok(a.posts.every((p:{slug:string})=>!b.posts.some((q:{slug:string})=>p.slug===q.slug)));
 assert.equal((await app.inject('/api/demo/unknown')).statusCode,404);assert.equal((await app.inject('/api/demo/example-blog%2F..%2Ftech-journal')).statusCode,404);
 assert.equal((await app.inject('/api/demo-sites')).statusCode,401);
 const login=await app.inject({method:'POST',url:'/api/auth/login',headers:{origin},payload:{email:'fixture@example.test',password:'test-only-password-123'}});assert.equal(login.statusCode,200);const h={cookie:String(login.headers['set-cookie']).split(';')[0]!};
 const list=await app.inject({url:'/api/demo-sites',headers:h});assert.equal(list.statusCode,200);assert.ok(list.json().every((x:{fixture_status:string})=>x.fixture_status==='verified_fixture'));
 const db=new DatabaseSync(join(dir,'demo-fixtures','example-blog.sqlite'));db.prepare("UPDATE site_settings SET value=? WHERE key='hero'").run('Isolated modification');db.close();
 assert.equal((await app.inject('/api/demo/example-blog')).json().settings.hero,'Isolated modification');assert.equal((await app.inject('/api/demo/tech-journal')).json().settings.hero,b.settings.hero);
 const ap=join(dir,'demo-fixtures','example-blog.sqlite'),bp=join(dir,'demo-fixtures','tech-journal.sqlite');renameSync(ap,ap+'.hold');try{assert.equal((await app.inject('/api/demo/example-blog')).statusCode,503);assert.equal((await app.inject('/api/demo/tech-journal')).statusCode,200);renameSync(bp,ap);try{assert.equal((await app.inject('/api/demo/example-blog')).statusCode,503)}finally{renameSync(ap,bp)}}finally{renameSync(ap+'.hold',ap)}
 r.run("UPDATE websites SET status='inactive' WHERE slug='example-blog'");assert.equal((await app.inject('/api/demo/example-blog')).statusCode,404);assert.equal((await app.inject('/api/demo/tech-journal')).statusCode,200);
 }finally{await app.close();r.close();rmSync(dir,{recursive:true,force:true})}
});
