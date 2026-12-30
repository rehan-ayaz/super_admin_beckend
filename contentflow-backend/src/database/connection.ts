import { DatabaseSync, backup } from 'node:sqlite';
import { mkdirSync, readFileSync, readdirSync, existsSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { createHash,randomUUID } from 'node:crypto';
import {RegistryDriver} from './registry-driver.js';
import {registryDatabase} from './registry-config.js';
export type Value=string|number|null;
export class Registry{
 private readonly sqlite?:DatabaseSync;
 private readonly pg?:RegistryDriver;
 get postgres(){return this.pg!==undefined}
 private get db(){if(!this.sqlite)throw Error('SQLite registry unavailable');return this.sqlite}
 constructor(path:string,postgres?:{folder:string;database?:string}){
  if(postgres){this.pg=new RegistryDriver(postgres.folder,postgres.database??registryDatabase);return}
  if(path!==':memory:')mkdirSync(dirname(path),{recursive:true});
  this.sqlite=new DatabaseSync(path);
  this.db.exec('PRAGMA foreign_keys=ON; PRAGMA busy_timeout=5000;');
  if(path!==':memory:')this.db.exec('PRAGMA journal_mode=WAL;');
 }
 all(sql:string,...args:Value[]){return this.pg?this.pg.query(sql,args).rows:this.db.prepare(sql).all(...args);}
 one(sql:string,...args:Value[]){return this.pg?this.pg.query(sql,args).rows[0]:this.db.prepare(sql).get(...args);}
 run(sql:string,...args:Value[]){return this.pg?this.pg.query(sql,args):this.db.prepare(sql).run(...args);}
 tx<T>(fn:()=>T):T{
  const exec=(sql:string)=>this.pg?this.pg.query(sql):this.db.exec(sql);
  exec(this.pg?'BEGIN':'BEGIN IMMEDIATE');
  try{const value=fn();exec('COMMIT');return value}
  catch(e){exec('ROLLBACK');throw e}
 }
 migrate(dir=resolve('src/database/migrations')){
  if(this.pg){this.assertReady();return}
  this.db.exec('CREATE TABLE IF NOT EXISTS schema_migrations(name TEXT PRIMARY KEY, checksum TEXT NOT NULL, applied_at TEXT NOT NULL)');
  for(const name of readdirSync(dir).filter(n=>/^\d+_.+\.sql$/.test(n)).sort()){
   const sql=readFileSync(resolve(dir,name),'utf8');
   const sum=createHash('sha256').update(sql).digest('hex');
   // SQLite requires foreign keys off during a parent table rebuild to avoid cascades.
   const rebuild=name==='009_account_email_scope.sql'&&!this.one('SELECT name FROM schema_migrations WHERE name=?',name);
   if(rebuild)this.db.exec('PRAGMA foreign_keys=OFF');
   try{
    this.tx(()=>{
     const old=this.one('SELECT checksum FROM schema_migrations WHERE name=?',name);
     if(old){
      if(old.checksum!==sum)throw new Error('Applied migration has changed');
      return;
     }
     this.db.exec(sql);
     if(rebuild&&this.one('PRAGMA foreign_key_check'))throw new Error('Account migration violated a foreign key');
     this.run('INSERT INTO schema_migrations VALUES(?,?,?)',name,sum,now());
    });
   }finally{
    if(rebuild)this.db.exec('PRAGMA foreign_keys=ON');
   }
  }
 }
 assertReady(){
  if(this.pg){
   if(!this.one("SELECT name FROM schema_migrations WHERE name='009_account_email_scope.sql'")||!this.one('SELECT id FROM github_authorization WHERE id=1'))throw Error('PostgreSQL registry migration required');
   return;
  }
  if(!this.one("SELECT name FROM sqlite_master WHERE type='table' AND name='accounts'"))throw new Error('Registry migrations required');
 }
 hasRecoveryTable(){return this.pg?!!this.one("SELECT to_regclass('public.admin_password_recovery_tokens') AS name")?.name:!!this.one("SELECT name FROM sqlite_master WHERE type='table' AND name='admin_password_recovery_tokens'")}
 audit(actor:string|null,action:string,target:string|null,outcome:'success'|'failure'='success',detail:string|null=null){this.run('INSERT INTO audit_logs VALUES(?,?,?,?,?,?,?)',randomUUID(),actor,action,target,outcome,detail,now());}
 async backup(dest:string){if(existsSync(dest))throw new Error('Backup destination already exists');mkdirSync(dirname(dest),{recursive:true});await backup(this.db,dest);}
 close(){this.pg?.close();this.sqlite?.close();}
}
export function openRegistry(config:{path:string;registryPgFolder?:string}){
 return new Registry(config.path,config.registryPgFolder?{folder:config.registryPgFolder}:undefined);
}
export const now=()=>new Date().toISOString();
