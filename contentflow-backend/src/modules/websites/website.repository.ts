import {createHash} from 'node:crypto';import {readFileSync} from 'node:fs';import {resolve} from 'node:path';import type {Registry} from '../../database/connection.js';import {pgPool,loadPgConfig,identities} from '../../database/postgres.js';import {demoKeySchema,settingsSchema,type DemoKey,type DemoContent} from '../../types/website.js';import {resolveWebsite,httpError} from '../../middleware/resolve-website.js';
import {readPublishedPosts} from '../../services/post.service.js';
export const postgresMigration=()=>readFileSync(resolve('src/database/postgres-migrations/001_content.sql'),'utf8');
export const postgresChecksum=()=>createHash('sha256').update(postgresMigration()).digest('hex');
export class PgWebsiteRepository{
 private pools;
 constructor(private r:Registry,path:string){const config=loadPgConfig(path);this.pools=Object.fromEntries(demoKeySchema.options.map(k=>[k,pgPool(config,k)])) as Record<DemoKey,ReturnType<typeof pgPool>>}
 async read(key:DemoKey,id:string):Promise<DemoContent>{
 const client=await this.pools[key].connect();
 try{
 const check=await client.query('SELECT current_database() AS db,current_user AS actor,website_id::text,slug FROM fixture_identity');
 if(check.rows.length!==1||check.rows[0].db!==identities[key].database||check.rows[0].actor!==identities[key].user||check.rows[0].website_id!==id||check.rows[0].slug!==key)throw Error('Database identity mismatch');
 const m=await client.query('SELECT checksum FROM content_migrations WHERE version=$1',[1]);if(m.rows[0]?.checksum!==postgresChecksum())throw Error('Schema checksum mismatch');
 const s=await client.query('SELECT key,value FROM settings');const settings=settingsSchema.parse(Object.fromEntries(s.rows.map(x=>[x.key,x.value])));
 const posts=await readPublishedPosts(client);
 return {slug:key,websiteId:id,demo:true,settings,posts};
 }finally{client.release()}
 }
 async resolve(slug:string){const {website,key}=resolveWebsite(this.r,slug);try{return await this.read(key,String(website.id))}catch{throw httpError(503,'Demo content currently unavailable')}}
 async list(){return Promise.all(this.r.all('SELECT w.id,w.slug,w.name,w.status,a.email AS owner_email FROM demo_sites d JOIN websites w ON w.id=d.website_id JOIN accounts a ON a.id=w.owner_id ORDER BY w.slug').map(async w=>{try{const k=demoKeySchema.parse(w.slug),c=await this.read(k,String(w.id));return {...w,fixture_status:'verified_postgresql',provider:'postgresql',database:identities[k].database,schema_version:1,article_count:c.posts.length,theme:c.settings.color,logo:c.settings.logo,headline:c.settings.hero}}catch{return {...w,fixture_status:'unavailable',provider:'postgresql',database:null,schema_version:null,article_count:null,theme:null,logo:null,headline:null}}}))}
 async close(){await Promise.all(Object.values(this.pools).map(p=>p.end()))}
}
