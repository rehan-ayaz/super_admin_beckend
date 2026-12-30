import { spawn, spawnSync } from 'node:child_process';
import { closeSync, cpSync, existsSync, mkdirSync, openSync, readFileSync, symlinkSync, unlinkSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { createRequire } from 'node:module';
import { pathToFileURL } from 'node:url';
import { sites, root, adapter, credentials, environment } from './registry.mjs';
import { readAdministratorCredential } from './administrator-credential.mjs';

const pg = process.env.MASTER_PG_BIN || 'D:/datab/workflow_db/bin';
const redis = process.env.MASTER_REDIS_EXE || 'D:/ContentFlow-LocalRuntime-20261221/memurai-developer-4.1.7/package/tools/memurai.exe';
const frontend = join(root, 'blog-cms-frontend');
const backend = join(root, 'blog-cms-backend');
const { Client } = createRequire(join(backend,'package.json'))('pg');
const [action, id, domain] = process.argv.slice(2);
const selected = sites.filter(s => !id || id === s.id);
if (!selected.length || !['provision','database','schema','api','build','web','restore','backup','stop','fixtures','integrations','challenge','verify'].includes(action)) throw Error('Invalid action or site');
if (['challenge','verify'].includes(action) && (!id || !domain)) throw Error('Specify a site and a domain');

function run(file, args, options = {}) {
  const result = spawnSync(file, args, { stdio: 'inherit', windowsHide: true, ...options });
  if (result.status !== 0) throw Error('Failed: ' + file);
}
function background(file, args, cwd, env, service) {
  const pidFile = join(cwd, service + '.pid');
  if (existsSync(pidFile)) { const pid=Number(readFileSync(pidFile,'utf8')); if (!Number.isSafeInteger(pid)||pid<1) throw Error('Invalid worker PID'); try { process.kill(pid,0); } catch(e) { if(e.code!=='ESRCH') throw e; unlinkSync(pidFile); } if(existsSync(pidFile)) throw Error('Worker already registered'); }
  const output = openSync(join(cwd, service + '.log'), 'a');
  const proc = spawn(file, args, { cwd, env, detached: true, stdio: ['ignore',output,output], windowsHide: true });
  closeSync(output);
  proc.unref();
  writeFileSync(pidFile, String(proc.pid), {flag:'wx'});
}
function stopWorker(cwd,service) {
  const pidFile = join(cwd,service+'.pid');
  if (!existsSync(pidFile)) return;
  const pid = Number(readFileSync(pidFile,'utf8'));
  if (!Number.isSafeInteger(pid) || pid < 1) throw Error('Invalid worker PID');
  const command = spawnSync('powershell.exe',['-NoProfile','-Command',
    '(Get-CimInstance Win32_Process -Filter "ProcessId='+pid+'").CommandLine'],{encoding:'utf8',windowsHide:true});
  if (command.status !== 0) throw Error('Worker lookup failed');
  const marker = service === 'redis' ? join(cwd,'redis.conf') : join(adapter,service+'.mjs');
  if (command.stdout.trim()) {
    if (!command.stdout.includes(marker)) throw Error('Worker PID mismatch');
    process.kill(pid,'SIGTERM');
  }
  unlinkSync(pidFile);
}
function copy(source, target, entries) {
  mkdirSync(target, { recursive: true });
  for (const entry of entries) cpSync(join(source, entry), join(target, entry), {
    recursive:true, filter: path => !path.split(/[\\/]/).some(part => part.startsWith('.env') || part === 'uploads' || part === 'backups')
  });
  const link = join(target, 'node_modules');
  if (!existsSync(link)) symlinkSync(join(source, 'node_modules'), link, 'junction');
}
async function provision(site) {
  const keys = credentials(site,true);
  const data = join(site.dir,'data');
  const pw = join(site.dir,'postgres.key');
  if (!existsSync(join(data,'PG_VERSION'))) {
    writeFileSync(pw,keys.bootstrap,{mode:0o600});
    run(join(pg,'initdb.exe'), ['-D',data,'-U',site.id+'_bootstrap','--pwfile='+pw,'-A','scram-sha-256','--encoding=UTF8','--locale=C']);
  }
  const ctl = join(pg,'pg_ctl.exe');
  if (spawnSync(ctl,['-D',data,'status']).status !== 0) {
    run(ctl,['-D',data,'-l',join(site.dir,'postgres.log'),'-o','-p '+site.pg+' -h 127.0.0.1 -c shared_buffers=32MB -c max_connections=20 -c work_mem=2MB -c maintenance_work_mem=32MB -c autovacuum_max_workers=1','-w','start']);
  }
  const connection = new URL(environment(site,'api').DATABASE_URL);
  connection.pathname = '/postgres';
  connection.username = site.id+'_bootstrap'; connection.password = keys.bootstrap;
  const client = new Client({connectionString:connection.href});
  await client.connect();
  try {
    const cluster = await client.query('SELECT current_setting($1) AS path', ['data_directory']);
    if (cluster.rows[0].path.replaceAll('/','\\').toLowerCase() !== data.toLowerCase()) throw Error('Wrong database cluster');
    const role = await client.query('SELECT rolsuper,rolcreatedb,rolcreaterole FROM pg_roles WHERE rolname=$1',[site.id]);
    if (!role.rowCount) await client.query("CREATE ROLE "+site.id+" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD '"+keys.postgres+"'");
    else if (role.rows[0].rolsuper || role.rows[0].rolcreatedb || role.rows[0].rolcreaterole) throw Error('Unsafe runtime role');
    const found = await client.query('SELECT pg_get_userbyid(datdba) AS owner FROM pg_database WHERE datname=$1',[site.database]);
    if (!found.rowCount) await client.query('CREATE DATABASE '+site.database+' OWNER '+site.id);
    else if(found.rows[0].owner!==site.id) throw Error('Database owner mismatch');
    await client.query('REVOKE CONNECT ON DATABASE postgres,template1 FROM PUBLIC');
  } finally { await client.end(); }
  const config = join(site.dir,'redis.conf');
  writeFileSync(config, ['bind 127.0.0.1','port '+site.redis,'protected-mode yes',
    'requirepass '+keys.redis,'save ""','appendonly no'].join('\n'),{mode:0o600});
  if (!existsSync(join(site.dir,'redis.pid'))) background(redis,[config],site.dir,environment(site,'web'),'redis');
}
for (const site of selected) {
  const api = join(site.dir,'api');
  const web = join(site.dir,'web');
  const node = process.execPath;
  const args = ['--import',pathToFileURL(join(backend,'node_modules','tsx','dist','loader.mjs')).href,join(adapter,'api.mjs')];
  console.log(action,site.id);
  if (action === 'challenge' || action === 'verify') run(node,[...args,action,domain],{cwd:api,env:environment(site,'api')});
  if (action === 'fixtures' || action === 'integrations') {
    const testRoot = join(site.dir,'fixtures');
    copy(frontend,testRoot,['lib','app','components','tsconfig.json','package.json']);
    copy(join(frontend,'backend'),join(testRoot,'backend'),['src','tests','package.json','tsconfig.json']);
    const env = {...environment(site,'api'),NODE_ENV:'test',CONTENTFLOW_TEST_LOCAL_FIXTURES:'1'};
    // Match the repository's synthetic runner, which starts without deployment overrides.
    delete env.ALLOW_PUBLIC_SIGNUP;
    delete env.CONTENTFLOW_MASTER_SITE;
    const files = action === 'fixtures' ?
      ['database-media','database-optimizer','page-revisions','seo-sitemap-policy','scalability','newsletter-campaigns','backup','cloudinary-postgres'] :
      ['auth-refresh','google'];
    const dotenv = join(testRoot,'backend','.env');
    if (action === 'integrations') {
      env.CONTENTFLOW_TEST_AUTH_DB = '1';
      env.GOOGLE_TEST_POSTGRES_BIN = pg;
      writeFileSync(dotenv,'DATABASE_URL='+env.DATABASE_URL,{mode:0o600,flag:'wx'});
    }
    try {
      run(node,[...args.slice(0,2),'--test','--test-concurrency=1',...files.map(n=>'backend/tests/'+n+'.test.ts')],{cwd:testRoot,env});
    } finally {
      if (action === 'integrations') unlinkSync(dotenv);
    }
  }
  if (action === 'database') await provision(site);
  if (action === 'provision' || action === 'schema') {
    const credential = site.administratorUsername ? await readAdministratorCredential(process.stdin,site.administratorUsername) : null;
    if (action === 'provision') await provision(site);
    copy(backend,api,['src','package.json','tsconfig.json']);
    const input = credential ? Buffer.from(JSON.stringify(credential),'utf8') : null;
    try { run(node,[...args,'provision'],{cwd:api,env:environment(site,'api'),...(input ? {input,stdio:['pipe','inherit','inherit']} : {})}); }
    finally { input?.fill(0); }
  }
  if (action === 'api') background(node,args,api,environment(site,'api'),'api');
  if (action === 'build') {
    if (existsSync(join(web,'web.pid'))) throw Error('Stop this demo before rebuilding');
    copy(frontend,web,['app','lib','components','public','backend/src','backend/package.json','backend/tsconfig.json',
      'package.json','package-lock.json','tsconfig.json','next.config.ts','next-env.d.ts','middleware.ts','eslint.config.mjs']);
    const nextConfig=join(web,'next.config.ts');
    const configSource=readFileSync(nextConfig,'utf8').replace(/cpus:\s*2/,'cpus: 1, webpackBuildWorker: true, webpackMemoryOptimizations: true');
    // Separate real typecheck avoids a second compiler competing with the build on low-memory hosts.
    run(node,[join(web,'node_modules','typescript','lib','tsc.js'),'--noEmit','--incremental','false','-p',join(web,'tsconfig.json')],{cwd:web,env:{...environment(site,'web'),NODE_OPTIONS:'--max-old-space-size=1536'}});
    const marker='const nextConfig: NextConfig = {';
    if(!configSource.includes(marker))throw Error('Unrecognized Next config');
    writeFileSync(nextConfig, configSource.replace(marker,marker+'\n  typescript: { ignoreBuildErrors: true },'));
    const sharp = createRequire(join(backend,'package.json'))('sharp');
    const xmlText=value=>String(value).replace(/[&<>"']/g,ch=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&apos;'}[ch]));
    const mark = '<rect width="48" height="48" rx="12" fill="'+site.color+'"/><text x="24" y="33" fill="white" text-anchor="middle" font-family="Arial" font-size="25">'+xmlText([...site.name][0])+'</text>';
    const svg = (width,height,body) => '<svg xmlns="http://www.w3.org/2000/svg" width="'+width+'" height="'+height+'">'+body+'</svg>';
    writeFileSync(join(web,'public','mark.svg'),svg(48,48,mark));
    writeFileSync(join(web,'public','brand.svg'),svg(240,48,mark+'<text x="58" y="32" font-family="Arial" font-size="24" font-weight="bold" fill="'+site.color+'">'+xmlText(site.name)+'</text>'));
    await sharp(Buffer.from(svg(1200,630,'<rect width="1200" height="630" fill="'+site.color+'"/><text x="600" y="330" fill="white" font-size="64" font-family="Arial" text-anchor="middle">'+xmlText(site.topic)+'</text>'))).png().toFile(join(web,'public','cover.png'));
    run(node,[join(web,'node_modules','next','dist','bin','next'),'build','--no-lint'],{cwd:web,env:environment(site,'web')});
  }
  if (action === 'web') background(node,[join(adapter,'web.mjs')],web,environment(site,'web'),'web');
  if (action === 'restore'||action==='backup') run(node,[join(adapter,'restore.mjs'),site.id,...(action==='backup'?['--backup-only']:[])],{cwd:site.dir,env:{...environment(site,'api'),MASTER_PG_BIN:pg}});
  if (action === 'stop') {
    stopWorker(web,'web');
    stopWorker(api,'api');
    stopWorker(site.dir,'redis');
    run(join(pg,'pg_ctl.exe'),['-D',join(site.dir,'data'),'-m','fast','-w','stop']);
  }
}
