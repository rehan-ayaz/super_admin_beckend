import { config } from './config/environment.js';import { openRegistry } from './database/connection.js';import { buildApp } from './app.js';import { recoverJobs } from './modules/websites/website.service.js';
const c=config();
if(!c.masterRoot&&!c.demoPgConfig&&process.env.CF_DEMO_FIXTURES!=="1")throw Error("Configure the Master Template, the dedicated PostgreSQL demo, or explicitly opt into test fixtures.");
const r=openRegistry(c);
r.assertReady();
if(!r.postgres){
 const migrations=['003_master_provisioning.sql','004_admin_password_recovery.sql','005_template_version_updates.sql','007_master_repository_selection.sql','008_submitted_site_administrator.sql','009_account_email_scope.sql'];
 if(migrations.some(name=>!r.one("SELECT name FROM schema_migrations WHERE name=?",name)))await r.backup(c.path+'.pre-migration-'+Date.now()+'.sqlite');
 r.migrate();
}
recoverJobs(r);
const app=await buildApp(r,c);
app.addHook('onClose',async()=>r.close());await app.listen({port:c.port,host:c.host});console.log('Super Admin API listening on '+c.host+':'+c.port);
for(const signal of ['SIGINT','SIGTERM'] as const)process.once(signal,()=>void app.close());
