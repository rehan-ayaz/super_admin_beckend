import {openRegistry} from '../database/connection.js';
import {config} from '../config/environment.js';
import {resolve,join,dirname} from 'node:path';
import {existsSync,mkdirSync} from 'node:fs';
import {execFileSync} from 'node:child_process';
import {registryConfig,registryDatabase} from '../database/registry-config.js';
const c=config();
if(!c.registryPgFolder&&!existsSync(c.path))throw Error('Registry not found');
const registry=openRegistry(c);
try{
 registry.assertReady();
 const dir=resolve(dirname(c.path),'backups');
 const name=new Date().toISOString().replace(/[:.]/g,'-');
 if(c.registryPgFolder){
  const pg=registryConfig(c.registryPgFolder,registryDatabase);
  const bin=process.env.CONTENTFLOW_PG_BIN||'D:/datab/workflow_db/bin';
  const dest=join(dir,name+'.dump');
  mkdirSync(dir,{recursive:true});
  if(existsSync(dest))throw Error('Backup already exists');
  execFileSync(join(bin,'pg_dump.exe'),['-h',pg.host,'-p',String(pg.port),'-U',pg.user,'-d',pg.database,'-Fc','-f',dest,'-w'],
   {env:{...process.env,PGPASSWORD:pg.password},windowsHide:true,stdio:'pipe'});
  const list=execFileSync(join(bin,'pg_restore.exe'),['--list',dest],{encoding:'utf8',windowsHide:true});
  if(!list.includes('TABLE DATA public accounts')||!list.includes('TABLE DATA public managed_sites'))throw Error('Invalid registry backup');
  console.log('Verified PostgreSQL registry backup: '+dest);
 }else{
  await registry.backup(join(dir,name+'.sqlite'));
  console.log('Registry backup created in private .local/backups.');
 }
}finally{registry.close()}
