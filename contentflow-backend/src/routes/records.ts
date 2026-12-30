import type {FastifyInstance} from 'fastify';
import {z} from 'zod';
import type {Registry} from '../database/connection.js';
import type {AdminGuard,RateLimit} from '../security/permissions.js';
import {httpError as err} from '../middleware/resolve-website.js';

const recordTableSchema=z.enum(['websites','owners','domains','databases','activity','errors']);
type RecordTable=z.infer<typeof recordTableSchema>;
const deleteSelectionSchema=z.union([
 z.object({ids:z.array(z.uuid()).min(1).max(500)}).strict(),
 z.object({all:z.literal(true),confirm:z.literal('DELETE ALL')}).strict(),
]);
type Selection=z.infer<typeof deleteSelectionSchema>;
type Result={deleted:number;reset:number;matched:number;blocked:number;auditRecorded:boolean;message?:string};
const tableMap:Record<RecordTable,{table:string;scope:string}>={
 websites:{table:'websites',scope:'1=1'},
 owners:{table:'accounts',scope:"role='owner'"},
 domains:{table:'domains',scope:'1=1'},
 databases:{table:'databases',scope:'1=1'},
 activity:{table:'audit_logs',scope:'1=1'},
 errors:{table:'errors',scope:'1=1'},
};
const isLog=(table:RecordTable)=>table==='activity'||table==='errors';

function websiteLifecycleBlocker(r:Registry,id:string):string|null{
 const website=r.one('SELECT status FROM websites WHERE id=?',id);
 if(!website)return 'Website registry record is missing.';
 if(r.one('SELECT 1 FROM managed_sites WHERE website_id=?',id)||r.one('SELECT 1 FROM demo_sites WHERE website_id=?',id)||r.one('SELECT 1 FROM submitted_site_admins WHERE website_id=?',id))return 'Managed or demo website resources are protected. Use their dedicated lifecycle workflow.';
 if(website.status!=='pending'&&website.status!=='failed')return 'Active or inactive websites are protected; only never-provisioned legacy registry records can be removed.';
 if(r.one('SELECT 1 FROM version_deployments WHERE website_id=?',id))return 'Website has version deployment history and cannot be removed here.';
 const job=r.one('SELECT id,status,step,error_code FROM provisioning_jobs WHERE website_id=?',id);
 if(!job)return 'Website has no verifiable unprovisioned job record.';
 if(r.one('SELECT 1 FROM provisioning_steps WHERE job_id=?',String(job.id)))return 'Website has infrastructure provisioning steps and cannot be removed here.';
 const pending=website.status==='pending'&&((job.status==='queued'&&job.step==='registry')||(job.status==='awaiting_infrastructure'&&job.step==='registry_ready'));
 const registryFailure=website.status==='failed'&&job.status==='failed'&&job.step==='initialize'&&job.error_code==='REGISTRY_INIT_FAILED';
 if(!pending&&!registryFailure)return 'Website lifecycle does not prove it has never been provisioned.';
 return null;
}
function websiteDeleteBlocker(r:Registry,id:string):string|null{
 const lifecycle=websiteLifecycleBlocker(r,id);if(lifecycle)return lifecycle;
 // The standard legacy website is one aggregate of empty registry metadata.
 // Require the complete shape and never touch a real runtime, file or database.
 const domains=r.all('SELECT hostname,status FROM domains WHERE website_id=?',id);
 const databases=r.all('SELECT provider,reference,status FROM databases WHERE website_id=?',id);
 if(domains.length!==1||domains[0]?.hostname!==null||domains[0]?.status!=='not_configured')return 'Website domain metadata must be empty and unconfigured first.';
 if(databases.length!==1||databases[0]?.provider!=='unconfigured'||databases[0]?.reference!==null||databases[0]?.status!=='not_configured')return 'Website database metadata must be empty and unconfigured first.';
 if(!r.one('SELECT 1 FROM website_config WHERE website_id=?',id))return 'Website initial configuration is missing; its aggregate cannot be safely removed.';
 return null;
}
function ownerBlocker(r:Registry,id:string):string|null{
 if(r.one('SELECT 1 FROM websites WHERE owner_id=?',id))return 'Owner is still associated with a website. Its identity is protected.';
 if(r.one('SELECT 1 FROM sessions WHERE account_id=?',id)||r.one('SELECT 1 FROM invitations WHERE account_id=?',id)||r.one('SELECT 1 FROM admin_password_recovery_tokens WHERE account_id=?',id))return 'Owner has session, invitation or recovery records and is not standalone.';
 if(r.one('SELECT 1 FROM audit_logs WHERE actor_id=?',id)||r.one('SELECT 1 FROM version_deployments WHERE requested_by=?',id))return 'Owner is referenced by audit or deployment history and cannot be removed here.';
 return null;
}
function metadataBlocker(r:Registry,table:'domains'|'databases',id:string):string|null{
 const row=table==='domains'
  ?r.one('SELECT website_id,status FROM domains WHERE id=?',id)
  :r.one('SELECT website_id,status,provider,reference FROM databases WHERE id=?',id);
 if(!row)return 'The registry metadata record is missing.';
 const site=String(row.website_id);
 const lifecycle=websiteLifecycleBlocker(r,site);if(lifecycle)return lifecycle;
 if(r.one("SELECT 1 FROM domains WHERE website_id=? AND status='verified'",site))return 'Verified domain metadata is protected; this does not remove DNS resources.';
 if(r.one("SELECT 1 FROM databases WHERE website_id=? AND status IN ('ready','failed')",site))return 'Ready or failed database resources require a dedicated lifecycle workflow.';
 if(table==='domains'&&row.status!=='unverified'&&row.status!=='not_configured')return 'Domain metadata is not safe to reset.';
 if(table==='databases'&&row.status!=='pending'&&row.status!=='not_configured')return 'Database metadata is not safe to reset.';
 return null;
}
function blocker(r:Registry,table:RecordTable,id:string):string|null{
 if(table==='websites')return websiteDeleteBlocker(r,id);
 if(table==='owners')return ownerBlocker(r,id);
 if(table==='domains'||table==='databases')return metadataBlocker(r,table,id);
 return null;
}
function deleteWebsiteMetadata(r:Registry,id:string):number{
 r.run('DELETE FROM provisioning_jobs WHERE website_id=?',id);
 r.run('DELETE FROM website_config WHERE website_id=?',id);
 r.run('DELETE FROM domains WHERE website_id=?',id);
 r.run('DELETE FROM databases WHERE website_id=?',id);
 // Owner is a separate identity, always preserved.
 return Number(r.run('DELETE FROM websites WHERE id=?',id).changes);
}
function resetMetadata(r:Registry,table:'domains'|'databases',id:string):number{
 // Preserve required rows and foreign keys; these are registry-only metadata resets.
 return table==='domains'
  ?Number(r.run("UPDATE domains SET hostname=NULL,status='not_configured' WHERE id=? AND (hostname IS NOT NULL OR status<>'not_configured')",id).changes)
  :Number(r.run("UPDATE databases SET provider='unconfigured',reference=NULL,status='not_configured' WHERE id=? AND (provider<>'unconfigured' OR reference IS NOT NULL OR status<>'not_configured')",id).changes);
}
/** All requested records are validated and affected atomically under BEGIN IMMEDIATE. */
export function deleteRecords(r:Registry,actor:string,table:RecordTable,selection:Selection):Result{
 const map=tableMap[table],all='all' in selection;
 const ids=all?[]:[...new Set(selection.ids)];
 const scope=all?'all':'selected';
 const where=map.scope+(all?'':' AND id IN ('+ids.map(()=>'?').join(',')+')');
 const auditAction='records.'+table+(table==='domains'||table==='databases'?'.reset':'.delete');
 let matched=0;
 try{return r.tx(()=>{
  if(isLog(table)){
   const found=r.one('SELECT COUNT(*) AS n FROM '+map.table+' WHERE '+where,...ids);matched=Number(found?.n??0);
   if(!all&&matched!==ids.length)throw err(404,'One or more selected records no longer exist. Nothing was deleted.');
   const deleted=Number(r.run('DELETE FROM '+map.table+' WHERE '+where,...ids).changes);
   const auditRecorded=deleted>0;
   // The deletion action itself is deliberately retained as a new audit record.
   if(auditRecorded)r.audit(actor,auditAction,table,'success','Deleted '+deleted+' records ('+scope+')');
   return {deleted,reset:0,matched,blocked:0,auditRecorded};
  }
  const selected=r.all('SELECT id FROM '+map.table+' WHERE '+where,...ids).map(row=>String(row.id));
  matched=selected.length;
  if(!all&&matched!==ids.length)throw err(404,'One or more selected records no longer exist or are protected. Nothing was changed.');
  const blocked=selected.map(id=>blocker(r,table,id)).filter((reason):reason is string=>reason!==null);
  if(blocked.length){
   // Count-only audit: never include input IDs, emails, secrets, or resource pointers.
   r.audit(actor,auditAction,table,'failure','Blocked '+blocked.length+' of '+matched+' requested records ('+scope+')');
   return {deleted:0,reset:0,matched,blocked:blocked.length,auditRecorded:true,message:'Nothing was changed. '+blocked[0]};
  }
  let deleted=0,reset=0;
  if(table==='websites')for(const id of selected)deleted+=deleteWebsiteMetadata(r,id);
  else if(table==='owners')for(const id of selected)deleted+=Number(r.run("DELETE FROM accounts WHERE id=? AND role='owner'",id).changes);
  else for(const id of selected)reset+=resetMetadata(r,table,id);
  const auditRecorded=deleted+reset>0;
  if(auditRecorded)r.audit(actor,auditAction,table,'success',(reset?'Reset '+reset+' metadata records':'Deleted '+deleted+' records')+' ('+scope+')');
  return {deleted,reset,matched,blocked:0,auditRecorded};
 })}catch(e){
  // Future FK dependencies are still protected by the database; do not surface
  // raw SQLite errors or partially delete any requested records.
  if((e as {errcode?:number})?.errcode===787||(e as {code?:string})?.code==='23503'){
   r.audit(actor,auditAction,table,'failure','Blocked by dependent registry records ('+scope+')');
   return {deleted:0,reset:0,matched,blocked:Math.max(1,matched),auditRecorded:true,message:'Nothing was changed. Dependent registry records prevent this operation.'};
  }
  throw e;
 }
}
export function registerRecordDeletion(app:FastifyInstance,r:Registry,admin:AdminGuard,limit:RateLimit){
 app.post('/api/records/:table/delete',async(req,reply)=>{
  const actor=admin(req,true),table=recordTableSchema.parse((req.params as {table:unknown}).table),selection=deleteSelectionSchema.parse(req.body);
  limit('records-delete:'+actor,20,60000);
  const result=deleteRecords(r,actor,table,selection);
  if(result.blocked)return reply.code(409).send({...result,code:'CONFLICT',requestId:req.id});
  return result;
 });
}
