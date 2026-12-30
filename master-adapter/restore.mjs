import { spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { join } from 'node:path';
import { createRequire } from 'node:module';
import { root, siteById, credentials, environment } from './registry.mjs';

const site = siteById(process.argv[2]);
const { Client } = createRequire(join(root,'blog-cms-backend','package.json'))('pg');
const url = new URL(environment(site,'api').DATABASE_URL);
const target = 'restore_'+site.id+'_'+randomBytes(5).toString('hex');
const dump = join(site.dir,target+'.dump');
const env = { ...environment(site,'web'), PGHOST:'127.0.0.1', PGUSER:site.id, PGPORT:String(site.pg),
  PGPASSWORD:credentials(site).postgres };
function run(name,args) {
  const result = spawnSync(join(process.env.MASTER_PG_BIN,name+'.exe'),args,{env,windowsHide:true,stdio:'inherit'});
  if (result.status !== 0) throw Error('Failure: '+name);
}
const source = new Client({connectionString:url.href});
await source.connect();
try {
  const { rows:[record] } = await source.query('SELECT site_id,primary_origin FROM master_site');
  if (record.site_id !== site.id || record.primary_origin !== site.origin) throw Error('Wrong cluster');
  run('pg_dump',['-Fc','-f',dump,site.database]);
  if(process.argv[3]==='--backup-only'){run('pg_restore',['--list',dump]);console.log('Verified private backup');}else{
  const adminUrl = new URL(url);
  adminUrl.pathname='/postgres';adminUrl.username=site.id+'_bootstrap';adminUrl.password=credentials(site).bootstrap;
  const admin = new Client({connectionString:adminUrl.href});
  await admin.connect();
  try { await admin.query('CREATE DATABASE '+target+' OWNER '+site.id); } finally { await admin.end(); }
  run('pg_restore',['--exit-on-error','--single-transaction','-d',target,dump]);
  url.pathname='/'+target;
  const restored = new Client({connectionString:url.href});
  await restored.connect();
  try {
    for (const table of ['master_site','settings','posts','pages','users','categories','schema_migrations']) {
      const sql = 'SELECT md5(string_agg(row_to_json(t)::text, chr(10) ORDER BY row_to_json(t)::text)) AS digest FROM '+table+' t';
      const a = await source.query(sql);
      const b = await restored.query(sql);
      if (a.rows[0].digest !== b.rows[0].digest) throw Error('Recovery mismatch: '+table);
    }
    console.log('Verified isolated restore',target);
  } finally { await restored.end(); }
  }
} finally { await source.end(); }
