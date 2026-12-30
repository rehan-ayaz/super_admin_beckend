import {readFileSync} from 'node:fs';
import {join,resolve} from 'node:path';
import pg from 'pg';

export const registryDatabase='contentflow_super_admin';
export const registryUser='cf_registry_runtime';
export const registryAdmin='cf_registry_admin';
export const registryPort=55434;
export const registryFolder=resolve('../.local/registry-postgres');

export function registryConfig(folder:string,database:string,admin=false){
 const password=readFileSync(join(folder,admin?'admin.key':'runtime.key'),'utf8').trim();
 if(!/^[a-zA-Z0-9_-]{43}$/.test(password))throw Error('Invalid registry credentials');
 return {host:'127.0.0.1',port:registryPort,database,user:admin?registryAdmin:registryUser,password,
  application_name:'contentflow-super-admin',connectionTimeoutMillis:4000,statement_timeout:4000,
  idle_in_transaction_session_timeout:10000};
}

export async function openRegistryClient(folder:string,database:string,admin=false){
 const config=registryConfig(folder,database,admin);
 const client=new pg.Client(config);
 client.on('error',()=>{ /* Queries report connection failures without logging private data. */ });
 try{
  await client.connect();
  const {rows:[identity]}=await client.query(`
   SELECT current_database() AS db,current_user AS actor,inet_server_port() AS port,
    ${admin?"current_setting('data_directory')":"NULL"} AS dir,rolsuper,rolcreatedb,rolcreaterole
   FROM pg_roles WHERE rolname=current_user
  `);
  if(!identity||identity.db!==database||identity.actor!==config.user||identity.port!==registryPort||
    (admin&&resolve(identity.dir).toLowerCase()!==resolve(folder,'data').toLowerCase())||
    (!admin&&(identity.rolsuper||identity.rolcreatedb||identity.rolcreaterole))){
   throw Error('Wrong PostgreSQL registry identity');
  }
  return client;
 }catch(e){await client.end().catch(()=>{});throw e}
}
