import { randomUUID } from 'node:crypto';
import { z } from 'zod';
import { Registry,now } from '../../database/connection.js';
import { digest,hashMasterPassword,verifyMasterPassword } from '../../security/crypto.js';
import {createSchema,type SubmittedCreate} from '../../schemas/website.schema.js';export {createSchema} from '../../schemas/website.schema.js';
export class Conflict extends Error{statusCode=409;constructor(message:string){super(message);}}
type LegacyCreate=z.infer<typeof createSchema>;
type Created={id:string;jobId:string;duplicate:boolean;slug:string};
type Register=(id:string,jobId:string)=>void;
function insertWebsite(r:Registry,actor:string,key:string,body:LegacyCreate,payloadHash:string,afterCreate?:Register):Created{
 if(body.hostname&&r.one('SELECT id FROM domains WHERE lower(hostname)=lower(?)',body.hostname))throw new Conflict('Domain already registered');
 const owner=r.one("SELECT id,status FROM accounts WHERE lower(email)=lower(?) AND role='owner'",body.ownerEmail);
 if(owner?.status==='disabled')throw new Conflict('Owner account unavailable');
 const created=now(),ownerId=owner?String(owner.id):randomUUID();if(!owner)r.run("INSERT INTO accounts VALUES(?,?,NULL,'owner','invited',?)",ownerId,body.ownerEmail,created);
 const id=randomUUID(),jobId=randomUUID();
 r.run("INSERT INTO websites VALUES(?,?,?,'pending',?,?,?)",id,body.name,body.slug,ownerId,created,created);
 r.run('INSERT INTO domains VALUES(?,?,?,?,?)',randomUUID(),id,body.hostname||null,body.hostname?'unverified':'not_configured',created);
 r.run("INSERT INTO databases VALUES(?,?,'unconfigured',NULL,'not_configured',?)",randomUUID(),id,created);
 r.run("INSERT INTO provisioning_jobs VALUES(?,?,?,?, 'queued','registry',0,0,NULL,?,?)",jobId,id,key,payloadHash,created,created);
 r.run('INSERT INTO website_config VALUES(?,?,?)',id,JSON.stringify({name:body.name,slug:body.slug,locale:'en',timezone:'UTC',template:body.template,ownerName:body.ownerName,color:body.color}),JSON.stringify(body.demo?[{title:'Welcome (demo)',body:'Replace this demonstration content before publishing.',demo:true}]:[]));
 afterCreate?.(id,jobId);
 r.audit(actor,'website.create',id);
 return {id,jobId,duplicate:false,slug:body.slug};
}
export function createWebsite(r:Registry,actor:string,key:string,body:LegacyCreate,afterCreate?:Register){
 const payloadHash=digest(JSON.stringify(body));
 return r.tx(()=>{
  const previous=r.one('SELECT * FROM provisioning_jobs WHERE request_key=?',key);
  if(previous){if(previous.request_hash!==payloadHash||r.one('SELECT 1 FROM submitted_site_admins WHERE website_id=?',String(previous.website_id)))throw new Conflict('Request key already used for different input');return {id:String(previous.website_id),jobId:String(previous.id),duplicate:true};}
  if(r.one('SELECT id FROM websites WHERE slug=?',body.slug))throw new Conflict('Website slug already exists');
  const created=insertWebsite(r,actor,key,body,payloadHash,afterCreate);
  return {id:created.id,jobId:created.jobId,duplicate:false};
 });
}
export function localSlug(name:string,requested?:string):string{
 let base=requested??name.normalize('NFKD').replace(/\p{M}/gu,'').toLowerCase().replace(/[^a-z0-9]/g,'');
 if(!/^[a-z]/.test(base))base='site'+base;
 // The legacy host uses an independently generated random site ID; reserve its
 // shape so no future slug-based host can share a browser cookie namespace.
 if(/^s[a-f0-9]{24}$/.test(base))base='site-'+base;
 return base.slice(0,63).replace(/-+$/,'');
}
function allocateSlug(r:Registry,base:string){
 for(let n=1;n<=10000;n++){
  const suffix=n===1?'':'-'+n;
  const slug=base.slice(0,63-suffix.length).replace(/-+$/,'')+suffix;
  if(!r.one('SELECT id FROM websites WHERE slug=?',slug)&&!r.one('SELECT website_id FROM managed_sites WHERE site_id=?',slug))return slug;
 }
 throw new Conflict('No unique website slug available for this title');
}
function lookupSubmittedRequest(r:Registry,key:string){
 return r.one('SELECT j.id,j.website_id,j.request_hash,w.slug,a.password_hash FROM provisioning_jobs j JOIN websites w ON w.id=j.website_id LEFT JOIN submitted_site_admins a ON a.website_id=j.website_id WHERE j.request_key=?',key);
}
/**
 * New credential flow: password validation is enforced by the request schema.
 * The only durable credential is the tenant-compatible salted verifier. The
 * idempotency fingerprint deliberately excludes the password entirely.
 */
export async function createSubmittedWebsite(r:Registry,actor:string,key:string,body:SubmittedCreate,afterCreate:Register):Promise<Created>{
 const fingerprint=digest(JSON.stringify({mode:'submitted-v1',name:body.name,email:body.ownerEmail,username:body.administratorUsername,template:body.template,slug:body.slug??null}));
 async function matchPrevious(previous:NonNullable<ReturnType<typeof lookupSubmittedRequest>>):Promise<Created>{
  if(previous.request_hash!==fingerprint||typeof previous.password_hash!=='string'||!await verifyMasterPassword(body.administratorPassword,previous.password_hash))throw new Conflict('Request key already used for different input');
  return {id:String(previous.website_id),jobId:String(previous.id),duplicate:true,slug:String(previous.slug)};
 }
 const prior=lookupSubmittedRequest(r,key);if(prior)return matchPrevious(prior);
 const passwordHash=await hashMasterPassword(body.administratorPassword);
 let raced:ReturnType<typeof lookupSubmittedRequest>=undefined;
 const created=r.tx(()=>{
  // BEGIN IMMEDIATE and the database UNIQUE constraints serialize slug allocation.
  raced=lookupSubmittedRequest(r,key);if(raced)return null;
  const slug=allocateSlug(r,localSlug(body.name,body.slug));
  const result=insertWebsite(r,actor,key,{name:body.name,slug,ownerEmail:body.ownerEmail,template:body.template,ownerName:'',color:'#145c43',demo:false},fingerprint,afterCreate);
  r.run('INSERT INTO submitted_site_admins(website_id,username,password_hash,created_at) VALUES(?,?,?,?)',result.id,body.administratorUsername,passwordHash,now());
  return result;
 });
 if(created)return created;
 if(raced)return matchPrevious(raced);
 throw new Conflict('Website request could not be completed');
}

export function provision(r:Registry,id:string,actor:string|null,fail=false){
 const job=r.one('SELECT * FROM provisioning_jobs WHERE id=?',id);if(!job)throw Object.assign(new Error('Job not found'),{statusCode:404});
 if(job.status==='completed'||job.status==='awaiting_infrastructure')return job;
 if(job.status==='failed'&&!job.retryable)throw new Conflict('Job is not retryable');
 r.tx(()=>{r.run("UPDATE provisioning_jobs SET status='running',step='initialize',attempts=attempts+1,updated_at=? WHERE id=?",now(),id);r.audit(actor,'provision.start',id);});
 try{r.tx(()=>{if(fail)throw new Error('fixture');if(!r.one('SELECT website_id FROM website_config WHERE website_id=?',String(job.website_id)))throw new Error('configuration missing');
 r.run("UPDATE provisioning_jobs SET status='awaiting_infrastructure',step='registry_ready',retryable=0,error_code=NULL,updated_at=? WHERE id=?",now(),id);
 r.run("UPDATE websites SET status='pending',updated_at=? WHERE id=?",now(),String(job.website_id));r.audit(actor,'provision.registry_ready',id,'success','Independent database and domain infrastructure not configured');});
 }catch{r.tx(()=>{r.run("UPDATE provisioning_jobs SET status='failed',step='initialize',retryable=1,error_code='REGISTRY_INIT_FAILED',updated_at=? WHERE id=?",now(),id);r.run("UPDATE websites SET status='failed',updated_at=? WHERE id=?",now(),String(job.website_id));r.audit(actor,'provision.failure',id,'failure','REGISTRY_INIT_FAILED');});}
 return r.one('SELECT * FROM provisioning_jobs WHERE id=?',id);
}
export function recoverJobs(r:Registry){for(const j of r.all("SELECT j.id FROM provisioning_jobs j LEFT JOIN managed_sites m ON m.website_id=j.website_id WHERE m.website_id IS NULL AND j.status IN ('queued','running')"))provision(r,String(j.id),null);}
