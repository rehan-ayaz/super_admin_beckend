import pg from 'pg';import {openRegistry} from '../database/connection.js';import {config} from '../config/environment.js';import {loadPgConfig,loadPgAdmin,identities} from '../database/postgres.js';import {demoKeySchema} from '../types/website.js';import {resolveWebsite} from '../middleware/resolve-website.js';import {resolveDemo} from '../modules/websites/demo-fixtures.js';import {postgresMigration,postgresChecksum,PgWebsiteRepository} from '../modules/websites/website.repository.js';
const env=config(),readPath=process.env.CF_DEMO_PG_CONFIG;if(!readPath||!process.env.CF_DEMO_PG_ADMIN)throw Error('Dedicated PostgreSQL setup required');
const read=loadPgConfig(readPath),adminConfig=loadPgAdmin(process.env.CF_DEMO_PG_ADMIN);
const registry=openRegistry(env),admin=new pg.Client(adminConfig);
try{
 await admin.connect();const server=await admin.query("SELECT current_user,inet_server_port() AS port,current_setting('data_directory') AS dir");
 if(server.rows[0].current_user!=='cf_demo_admin'||server.rows[0].port!==55433||!String(server.rows[0].dir).replaceAll('\\','/').endsWith('/super-admin-cms/.local/postgres-data'))throw Error('Wrong PostgreSQL cluster');
 for(const key of demoKeySchema.options){
 const {website}=resolveWebsite(registry,key,true),id=String(website.id),identity=identities[key],credentials=read.sites[key];
 if(!/^[A-Za-z0-9_-]{32,}$/.test(credentials.password))throw Error('Invalid generated credential');
 const rr=await admin.query('SELECT rolname FROM pg_roles WHERE rolname=$1',[identity.user]);
 if(!rr.rowCount)await admin.query("CREATE ROLE "+identity.user+" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT PASSWORD '"+credentials.password+"'");
 const db=await admin.query('SELECT datname FROM pg_database WHERE datname=$1',[identity.database]);
 if(!db.rowCount)await admin.query('CREATE DATABASE '+identity.database+' OWNER cf_demo_admin');
 await admin.query('REVOKE CONNECT,TEMPORARY ON DATABASE '+identity.database+' FROM PUBLIC');
 await admin.query('GRANT CONNECT ON DATABASE '+identity.database+' TO '+identity.user);
 const client=new pg.Client({...adminConfig,database:identity.database});await client.connect();try{
 await client.query('BEGIN');try{
 const exists=await client.query("SELECT to_regclass('public.content_migrations') AS tbl");
 if(exists.rows[0].tbl){const m=await client.query('SELECT checksum FROM content_migrations WHERE version=$1',[1]);const i=await client.query('SELECT website_id::text,slug FROM fixture_identity');if(m.rows[0]?.checksum!==postgresChecksum()||i.rows.length!==1||i.rows[0].website_id!==id||i.rows[0].slug!==key)throw Error('Existing database identity/schema conflict; refused overwrite');}
 else {
 const content=resolveDemo(registry,env.path,key);
 await client.query('CREATE TABLE content_migrations(version integer PRIMARY KEY,checksum text NOT NULL)');await client.query(postgresMigration());await client.query('INSERT INTO content_migrations VALUES($1,$2)',[1,postgresChecksum()]);
 await client.query('INSERT INTO fixture_identity VALUES($1,$2)',[id,key]);await client.query('INSERT INTO users VALUES($1,$2,$3,$4)',[website.owner_id,website.owner_email,'owner',website.owner_status]);
 await client.query('INSERT INTO categories(slug,name) VALUES($1,$2)',['general','General']);
 for(const [k,v] of Object.entries(content.settings))await client.query('INSERT INTO settings VALUES($1,$2)',[k,v]);
 for(const post of content.posts)await client.query("INSERT INTO posts(slug,title,summary,content,published_at,status,category_id) VALUES($1,$2,$3,$4,$5,'published',1)",[post.slug,post.title,post.summary,post.content,post.published_at]);
 }
 await client.query('REVOKE CREATE ON SCHEMA public FROM PUBLIC');await client.query('GRANT USAGE ON SCHEMA public TO '+identity.user);await client.query('REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC');await client.query('GRANT SELECT ON fixture_identity,content_migrations,settings,posts,categories TO '+identity.user);
 await client.query('COMMIT');
 }catch(e){await client.query('ROLLBACK');throw e}
 }finally{await client.end()}
 }
 const repository=new PgWebsiteRepository(registry,readPath);try{for(const key of demoKeySchema.options){const actual=await repository.resolve(key);registry.tx(()=>{const current=registry.one('SELECT provider,reference,status FROM databases WHERE website_id=?',actual.websiteId);if(current?.provider!=='postgresql'||current?.reference!==identities[key].database||current?.status!=='ready'){registry.run("UPDATE databases SET provider='postgresql',reference=?,status='ready' WHERE website_id=?",identities[key].database,actual.websiteId);registry.run("UPDATE provisioning_jobs SET step='demo_database_ready' WHERE website_id=? AND status='awaiting_infrastructure'",actual.websiteId);registry.audit(null,'demo.database.verified',actual.websiteId,'success','Dedicated PostgreSQL demo database verified');}});console.log('Verified PostgreSQL demo: '+key+' ('+actual.posts.length+' published posts)');}}finally{await repository.close()}
}catch{console.error('Dedicated PostgreSQL initialization failed safely. Inspect cluster and registry locally.');process.exitCode=1;}finally{await admin.end().catch(()=>{});registry.close();}
