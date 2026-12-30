import type {FastifyInstance,FastifyRequest} from 'fastify';import {z} from 'zod';import {Registry,now} from '../database/connection.js';import type {AdminGuard,RateLimit} from '../security/permissions.js';import {createWebsite,createSubmittedWebsite,provision} from '../modules/websites/website.service.js';import {websiteCreateRequestSchema,retryCredentialSchema} from '../schemas/website.schema.js';import {listDemos} from '../modules/websites/demo-fixtures.js';import type {PgWebsiteRepository} from '../modules/websites/website.repository.js';import {httpError as err} from '../middleware/resolve-website.js';
import type {MasterProvisioner} from '../modules/websites/master-provisioner.js';
export function registerWebsites(app:FastifyInstance,r:Registry,c:{path:string},admin:AdminGuard,limit:RateLimit,pgDemo:PgWebsiteRepository|null,master:MasterProvisioner|null=null){
 const param=(req:FastifyRequest)=>z.uuid().parse((req.params as {id:string}).id);
 app.get('/api/demo-sites',async(req)=>{admin(req);return pgDemo?await pgDemo.list():listDemos(r,c.path);});
 app.get('/api/websites',async(req)=>{admin(req);return r.all('SELECT w.*,a.email AS owner_email,j.status AS job_status FROM websites w JOIN accounts a ON a.id=w.owner_id JOIN provisioning_jobs j ON j.website_id=w.id ORDER BY w.created_at DESC LIMIT 500');});
 app.post('/api/websites',async(req,reply)=>{
  const actor=admin(req,true),key=z.uuid().parse(req.headers['idempotency-key']),body=websiteCreateRequestSchema.parse(req.body);
  if('administratorUsername' in body){
   if(!master)throw err(503,'Local provisioning unavailable');
   master.validate(body.name,true);
   limit('submitted-create:'+actor,10,60000);
   const result=await createSubmittedWebsite(r,actor,key,body,(id,jobId)=>master.register(id,jobId));
   const job=r.one('SELECT * FROM provisioning_jobs WHERE id=?',result.jobId);
   if(job?.status==='queued'||job?.status==='running'){
    const remembered=master.rememberSubmittedPassword(result.jobId,body.administratorPassword);
    // If the bounded transient queue is full, keep the durable hash and let
    // the job fail safely at validation with the explicit password re-entry
    // state rather than persist plaintext or create a duplicate website.
    if(!remembered&&job.status==='queued')r.tx(()=>{
     const timestamp=now();
     r.run("UPDATE provisioning_jobs SET status='failed',retryable=1,error_code='OWNER_PASSWORD_REENTRY_REQUIRED',updated_at=? WHERE id=? AND status='queued'",timestamp,result.jobId);
     r.run("UPDATE provisioning_steps SET status='failed',finished_at=?,message='Re-enter the original administrator password' WHERE job_id=? AND step='validation' AND status='pending'",timestamp,result.jobId);
     r.run("UPDATE websites SET status='failed',updated_at=? WHERE id=?",timestamp,result.id);
     r.run("UPDATE databases SET status='failed' WHERE website_id=?",result.id);
    });
   }
   master.kick();
   return reply.code(result.duplicate?200:201).send({...result,job:r.one('SELECT * FROM provisioning_jobs WHERE id=?',result.jobId)});
  }
  if(master)master.validate(body.name);
  const result=createWebsite(r,actor,key,body,master?(id,jobId)=>master.register(id,jobId):undefined);
  const job=master?r.one('SELECT * FROM provisioning_jobs WHERE id=?',result.jobId):provision(r,result.jobId,actor);
  if(master)master.kick();
  return reply.code(result.duplicate?200:201).send({...result,job});
 });
 app.get('/api/websites/:id',async(req)=>{
  admin(req);const id=param(req),website=r.one('SELECT w.*,a.email AS owner_email FROM websites w JOIN accounts a ON a.id=w.owner_id WHERE w.id=?',id);if(!website)throw err(404,'Website not found');
  const job=r.one('SELECT id,status,step,attempts,retryable,error_code,updated_at FROM provisioning_jobs WHERE website_id=?',id);
  const managed=r.one('SELECT template_version,preview_url,owner_revealed_at FROM managed_sites WHERE website_id=?',id);
  // Never select the salted verifier into a response. Submitted identity and
  // retry state are safe metadata; credentials can never be revealed.
  const submitted=r.one('SELECT username,verified_at FROM submitted_site_admins WHERE website_id=?',id);
  const visibleManaged=managed?{...managed,credential_mode:submitted?'submitted':'legacy',administrator_username:submitted?String(submitted.username):null,password_reentry_required:!!submitted&&!submitted.verified_at&&job?.status==='failed'}:null;
  return {website,domain:r.one('SELECT * FROM domains WHERE website_id=?',id),database:r.one('SELECT * FROM databases WHERE website_id=?',id),job,configuration:r.one('SELECT * FROM website_config WHERE website_id=?',id),managed:visibleManaged,steps:r.all('SELECT s.step,s.position,s.status,s.started_at,s.finished_at,s.message FROM provisioning_steps s JOIN provisioning_jobs j ON j.id=s.job_id WHERE j.website_id=? ORDER BY s.position',id)};
 });
 app.post('/api/jobs/:id/retry',async(req)=>{
  const actor=admin(req,true);limit('retry:'+actor,10,60000);const id=param(req);
  const empty=req.body===undefined||req.body!==null&&typeof req.body==='object'&&!Array.isArray(req.body)&&Object.keys(req.body).length===0;
  const administratorPassword=empty?undefined:retryCredentialSchema.parse(req.body).administratorPassword;
  if(master&&r.one('SELECT j.id FROM provisioning_jobs j JOIN managed_sites m ON m.website_id=j.website_id WHERE j.id=?',id))return master.retry(id,actor,administratorPassword);
  if(administratorPassword!==undefined)throw err(400,'Administrator password is not required for this retry');
  return provision(r,id,actor);
 });
 app.post('/api/websites/:id/owner-credential',async(req)=>{const actor=admin(req,true);if(!master)throw err(503,'Local provisioning unavailable');limit('credential:'+actor,10,60000);return master.reveal(param(req),actor);});
 app.patch('/api/websites/:id/status',async(req)=>{const actor=admin(req,true),id=param(req),{status}=z.object({status:z.enum(['inactive','pending'])}).strict().parse(req.body);r.tx(()=>{const w=r.one('SELECT status FROM websites WHERE id=?',id);if(!w)throw err(404,'Website not found');if(r.one('SELECT website_id FROM managed_sites WHERE website_id=?',id))throw err(409,'Managed website lifecycle requires runtime controls');if(w.status==='failed')throw err(409,'Retry failed provisioning first');r.run('UPDATE websites SET status=?,updated_at=? WHERE id=?',status,now(),id);r.audit(actor,'website.status',id,'success',status);});return {ok:true};});
}
