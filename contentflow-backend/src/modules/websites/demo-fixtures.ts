import {DatabaseSync} from 'node:sqlite';
import {existsSync,mkdirSync,readFileSync} from 'node:fs';
import {dirname,join,resolve} from 'node:path';
import {randomUUID,createHash} from 'node:crypto';
import {z} from 'zod';
import {Registry,now} from '../../database/connection.js';
import {createSchema,createWebsite,provision} from './website.service.js';
const keySchema=z.enum(['example-blog','tech-journal']);
type Key=z.infer<typeof keySchema>;
const err=(statusCode:number,message:string)=>Object.assign(new Error(message),{statusCode});
const settingsSchema=z.object({name:z.string().min(1),logo:z.string().min(1).max(4),color:z.string().regex(/^#[0-9a-fA-F]{6}$/),hero:z.string(),intro:z.string(),about:z.string(),contact:z.string().email(),description:z.string()});
type Post={slug:string;title:string;summary:string;content:string;published_at:string};
const data:Record<Key,{settings:z.infer<typeof settingsSchema>;posts:Omit<Post,'published_at'>[];owner:string}>={
 'example-blog':{owner:'example-blog-owner@example.test',settings:{name:'Example Blog',logo:'EB',color:'#256b62',hero:'Small moments, meaningful stories.',intro:'A thoughtful collection of ideas for everyday life, creativity and intentional living.',about:'Example Blog is a fictional demo publication about everyday life. The essays are sample content.',contact:'example-blog@example.test',description:'Demo stories about everyday living.'},posts:[
 {slug:'slow-mornings',title:'The joy of a slow morning',summary:'A little space to reset before the day begins.',content:'Begin with a quiet moment. Open the window, make a warm drink, and write one small intention for the day.\n\nThis article is sample content for the Example Blog demonstration.'},
 {slug:'weekend-notebook',title:'A weekend notebook',summary:'Collect small observations on your next walk.',content:'Carry a notebook and notice the changing light, sounds and textures. A few lines can preserve a memory.\n\nDemo article.'}]},
 'tech-journal':{owner:'tech-journal-owner@example.test',settings:{name:'Tech Journal',logo:'TJ',color:'#4338a8',hero:'Understand the technology shaping tomorrow.',intro:'Clear, practical perspectives on digital tools, software and the future of computing.',about:'Tech Journal is a fictional technology demo publication. All articles are sample content.',contact:'tech-journal@example.test',description:'Demo articles exploring technology and software.'},posts:[
 {slug:'reliable-software',title:'What makes software reliable?',summary:'Design for clear failures and predictable recovery.',content:'Reliable software uses explicit contracts, tests, and observable failures. Start by checking your system boundaries.\n\nThis article is sample content for the Tech Journal demonstration.'},
 {slug:'digital-workspace',title:'Build a calmer digital workspace',summary:'Simple ways to make your tools work for you.',content:'Organize files by task, document repeatable workflows, and keep private data separate from experiments.\n\nDemo article.'}]}
};
const schemaFile=()=>resolve('src/database/demo-migrations/001_content.sql');
function fixturePath(registryPath:string,key:Key){if(registryPath===':memory:')throw Error('A file-backed test registry is required');return join(dirname(resolve(registryPath)),'demo-fixtures',key+'.sqlite');}
function verify(db:DatabaseSync,id:string,key:Key){const identity=db.prepare('SELECT website_id,slug FROM fixture_identity').all();if(identity.length!==1||identity[0]?.website_id!==id||identity[0]?.slug!==key)throw Error('Fixture identity mismatch');const migration=db.prepare("SELECT checksum FROM content_migrations WHERE version=1").get();if(migration?.checksum!==createHash('sha256').update(readFileSync(schemaFile(),'utf8')).digest('hex'))throw Error('Unexpected fixture schema');}
function openFixture(registryPath:string,id:string,key:Key){const path=fixturePath(registryPath,key);if(!existsSync(path))throw Error('Fixture missing');const db=new DatabaseSync(path,{readOnly:true});try{verify(db,id,key);return db}catch(e){db.close();throw e}}
function readFixture(registryPath:string,id:string,key:Key){
 const db=openFixture(registryPath,id,key);try{
 const settings=settingsSchema.parse(Object.fromEntries(db.prepare('SELECT key,value FROM site_settings').all().map(x=>[String(x.key),String(x.value)])));
 const posts=db.prepare("SELECT slug,title,summary,content,published_at FROM posts WHERE status='published' ORDER BY published_at DESC, id DESC").all() as unknown as Post[];
 return {settings,posts};
 }finally{db.close()}
}
function initFixture(registryPath:string,id:string,key:Key){
 const path=fixturePath(registryPath,key);mkdirSync(dirname(path),{recursive:true});const db=new DatabaseSync(path);
 try{
 db.exec('PRAGMA busy_timeout=5000; BEGIN IMMEDIATE');try{
 const sql=readFileSync(schemaFile(),'utf8'),sum=createHash('sha256').update(sql).digest('hex');
 if(db.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name='content_migrations'").get()){verify(db,id,key);}
 else {
 if(db.prepare("SELECT COUNT(*) AS n FROM sqlite_master WHERE type='table'").get()?.n!==0)throw Error('Unrecognized fixture database');
 db.exec('CREATE TABLE content_migrations(version INTEGER PRIMARY KEY, checksum TEXT NOT NULL);'+sql);
 db.prepare('INSERT INTO content_migrations VALUES(1,?)').run(sum);db.prepare('INSERT INTO fixture_identity VALUES(?,?)').run(id,key);
 const setting=db.prepare('INSERT INTO site_settings VALUES(?,?)');for(const [k,v] of Object.entries(data[key].settings))setting.run(k,v);
 const post=db.prepare("INSERT INTO posts(slug,title,summary,content,published_at,status) VALUES(?,?,?,?,?,'published')");
 data[key].posts.forEach((p,i)=>post.run(p.slug,p.title,p.summary,p.content,new Date(Date.UTC(2026,11,20-i)).toISOString()));
 }
 db.exec('COMMIT');
 }catch(e){db.exec('ROLLBACK');throw e}
 }finally{db.close()}
}
export function seedDemoSites(r:Registry,registryPath:string,actor:string){
 for(const key of keySchema.options){
 const prior=r.one('SELECT d.website_id,w.slug FROM demo_sites d JOIN websites w ON w.id=d.website_id WHERE d.fixture_key=?',key);
 let id:string;
 if(prior){id=String(prior.website_id);if(prior.slug!==key)throw Error('Registered demo identity mismatch');}
 else {
 // Reserve the demo registration before initialization; reruns recover failed fixture initialization.
 if(r.one('SELECT id FROM websites WHERE slug=?',key))throw err(409,'Reserved demo slug already belongs to a non-demo website');
 const x=createWebsite(r,actor,randomUUID(),createSchema.parse({name:data[key].settings.name,slug:key,ownerEmail:data[key].owner,demo:false}));
 id=x.id;provision(r,x.jobId,actor);
 r.tx(()=>{r.run('INSERT INTO demo_sites VALUES(?,?,?)',id,key,now());r.audit(actor,'demo.register',id);});
 }
 initFixture(registryPath,id,key);
 }
}
function registered(r:Registry,slug:string){const k=keySchema.safeParse(slug);if(!k.success)throw err(404,'Demo website not found');const w=r.one("SELECT w.id,w.slug,w.status,w.name,a.email AS owner_email,d.fixture_key FROM demo_sites d JOIN websites w ON w.id=d.website_id JOIN accounts a ON a.id=w.owner_id WHERE w.slug=? AND d.fixture_key=?",slug,k.data);if(!w||w.status==='inactive'||w.status==='failed')throw err(404,'Demo website not available');return {w,key:k.data};}
export function resolveDemo(r:Registry,registryPath:string,slug:string){
 const {w,key}=registered(r,slug);
 try{const content=readFixture(registryPath,String(w.id),key);return {slug:key,websiteId:String(w.id),demo:true,...content};}catch{throw err(503,'Demo content currently unavailable');}
}
export function listDemos(r:Registry,registryPath:string){
 return r.all('SELECT w.id,w.slug,w.name,w.status,a.email AS owner_email FROM demo_sites d JOIN websites w ON w.id=d.website_id JOIN accounts a ON a.id=w.owner_id ORDER BY w.slug').map(w=>{
 try{const k=keySchema.parse(w.slug),c=readFixture(registryPath,String(w.id),k);return {...w,fixture_status:'verified_fixture',schema_version:1,article_count:c.posts.length,theme:c.settings.color,logo:c.settings.logo,headline:c.settings.hero};}
 catch{return {...w,fixture_status:'unavailable',schema_version:null,article_count:null,theme:null,logo:null,headline:null};}
 });
}
