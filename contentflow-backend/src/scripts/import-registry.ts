import {DatabaseSync} from 'node:sqlite';
import {readFileSync,existsSync} from 'node:fs';
import {resolve,join} from 'node:path';
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
import {openRegistryClient,registryConfig,registryFolder,registryDatabase,registryUser} from '../database/registry-config.js';

const tables=[
 'schema_migrations','accounts','settings','websites','sessions','domains','databases',
 'provisioning_jobs','website_config','invitations','audit_logs','errors','rate_windows',
 'demo_sites','managed_sites','provisioning_steps','admin_password_recovery_tokens',
 'template_releases','version_deployments','template_update_state','github_authorization',
 'master_repository_settings','master_repository_slots','submitted_site_admins'
];
const [input,mode]=process.argv.slice(2);
if(!input||!existsSync(input)||!['rehearsal','cutover'].includes(mode??''))throw Error('Provide a verified SQLite backup and rehearsal or cutover');
const database=mode==='rehearsal'?'contentflow_registry_rehearsal':registryDatabase;
const source=new DatabaseSync(resolve(input),{readOnly:true});
const schema=readFileSync(resolve('src/database/registry-postgres/001_registry.sql'),'utf8');
const quote=(name:string)=>'"'+name.replaceAll('"','""')+'"';
const digest=(rows:unknown[])=>createHash('sha256').update(JSON.stringify(rows.map(row=>JSON.stringify(row)).sort())).digest('hex');

async function createTarget(){
 const bootstrap=await openRegistryClient(registryFolder,'postgres',true);
 try{
  const role=await bootstrap.query('SELECT 1 FROM pg_roles WHERE rolname=$1',[registryUser]);
  if(!role.rowCount){
   const password=registryConfig(registryFolder,database).password;
   await bootstrap.query("CREATE ROLE "+registryUser+" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT PASSWORD '"+password+"'");
  }
  const exists=await bootstrap.query('SELECT 1 FROM pg_database WHERE datname=$1',[database]);
  if(!exists.rowCount)await bootstrap.query('CREATE DATABASE '+database);
  await bootstrap.query('REVOKE ALL ON DATABASE '+database+' FROM PUBLIC');
  await bootstrap.query('GRANT CONNECT ON DATABASE '+database+' TO '+registryUser);
 }finally{await bootstrap.end()}
}

async function migrate(){
 assert.equal(source.prepare('PRAGMA integrity_check').get()?.integrity_check,'ok');
 assert.equal(source.prepare('PRAGMA foreign_key_check').all().length,0);
 const sourceTables=source.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'").all();
 assert.deepEqual(sourceTables.map(t=>t.name).sort(),[...tables].sort());
 for(const migration of source.prepare('SELECT name,checksum FROM schema_migrations').all()){
  const file=readFileSync(join('src/database/migrations',String(migration.name)));
  assert.equal(createHash('sha256').update(file).digest('hex'),migration.checksum);
 }
 await createTarget();
 const client=await openRegistryClient(registryFolder,database,true);
 try{
  await client.query('BEGIN');
  await client.query('SELECT pg_advisory_xact_lock(55434)');
  const existing=await client.query("SELECT tablename FROM pg_tables WHERE schemaname='public'");
  if(existing.rowCount)throw Error('Refusing to overwrite an existing registry');
  await client.query(schema);
  await client.query('REVOKE CREATE ON SCHEMA public FROM PUBLIC');
  const counts:Record<string,number>={};
  for(const table of tables){
   const columns=source.prepare('PRAGMA table_info('+quote(table)+')').all().map(c=>String(c.name));
   const names=columns.map(quote).join(',');
   const rows=source.prepare('SELECT '+names+' FROM '+quote(table)).all();
   const fields=(await client.query('SELECT * FROM '+quote(table)+' LIMIT 0')).fields.map(f=>f.name);
   assert.deepEqual(fields.sort(),[...columns].sort());
   const insert='INSERT INTO '+quote(table)+' ('+names+') VALUES ('+columns.map((_,i)=>'$'+(i+1)).join(',')+')';
   for(const row of rows)await client.query(insert,columns.map(col=>row[col]));
   const result=await client.query({text:'SELECT '+names+' FROM '+quote(table),rowMode:'array'});
   const actual=result.rows.map(row=>row.map((value:unknown,i:number)=>result.fields[i]?.dataTypeID===20&&value!==null?Number(value):value));
   if(digest(rows.map(row=>columns.map(col=>row[col])))!==digest(actual))throw Error('Data verification failed for '+table);
   counts[table]=rows.length;
  }
  await client.query('SET CONSTRAINTS ALL IMMEDIATE');
  await client.query('GRANT USAGE ON SCHEMA public TO '+registryUser);
  await client.query('GRANT SELECT,INSERT,UPDATE,DELETE ON ALL TABLES IN SCHEMA public TO '+registryUser);
  await client.query('REVOKE INSERT,UPDATE,DELETE ON schema_migrations FROM '+registryUser);
  await client.query('COMMIT');
  console.log(JSON.stringify({database,tables:tables.length,rows:Object.values(counts).reduce((a,b)=>a+b,0),counts}));
 }catch(e){await client.query('ROLLBACK');throw e}
 finally{await client.end()}
}
try{await migrate()}catch(e){
 const error=e as {code?:string;table?:string;constraint?:string;message?:string};
 console.error('Import failed',error.code??error.message,error.table??'',error.constraint??'');
 process.exitCode=1;
}finally{source.close()}
