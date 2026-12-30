import Fastify,{type FastifyRequest,type FastifyReply} from 'fastify';
import cookie from '@fastify/cookie';import cors from '@fastify/cors';import helmet from '@fastify/helmet';import {randomUUID} from 'node:crypto';import {z} from 'zod';
import {Registry,now} from './database/connection.js';import type {Config} from './config/environment.js';import {digest,hashPassword,verifyPassword,token,sessionCsrf} from './security/crypto.js';

import {MasterProvisioner} from './modules/websites/master-provisioner.js';
import {PgWebsiteRepository} from './modules/websites/website.repository.js';
import {permissions,expireSessions,validSessionToken} from './security/permissions.js';import {registerHealth} from './routes/health.js';import {registerPosts} from './routes/posts.js';import {registerWebsites} from './routes/websites.js';
import {registerRecordDeletion} from './routes/records.js';
import {registerVersionUpdates,type UpdateRouteOptions} from './routes/updates.js';
import {registerMasterRepository,type RepositoryRouteOptions} from './routes/master-repository.js';
import {registerPasswordRecovery} from './routes/password-recovery.js';
import {RecoveryMailManager,type RecoveryMail} from './services/recovery-mail.js';
import {registerRecoverySettings} from './routes/recovery-settings.js';
const err=(statusCode:number,message:string)=>Object.assign(new Error(message),{statusCode});
export async function buildApp(r:Registry,c:Config,updatesOptions:UpdateRouteOptions={},repositoryOptions:RepositoryRouteOptions={},sendRecovery?:RecoveryMail){
 const pgDemo=c.demoPgConfig?new PgWebsiteRepository(r,c.demoPgConfig):null;
 const master=c.masterRoot?new MasterProvisioner(r,c.masterRoot,c.localStagingDomain):null;
 const app=Fastify({logger:false,bodyLimit:65536,trustProxy:false,genReqId:()=>randomUUID()});
 // Super Admin is never an indexable website. Apply the directive to all responses,
 // including plugin-generated preflight, errors and otherwise public health/assets.
 app.addHook('onSend',async(_req,reply,payload)=>{reply.header('X-Robots-Tag','noindex, nofollow');return payload;});
 if(pgDemo)app.addHook('onClose',async()=>pgDemo.close());
 await app.register(cookie);await app.register(cors,{origin:c.origin,credentials:true,allowedHeaders:['content-type','x-csrf-token','idempotency-key']});await app.register(helmet);
 const cn=c.secure?'__Host-cf_super_session':'cf_super_session';const co={httpOnly:true,secure:c.secure,sameSite:'strict' as const,path:'/'};
 const {session,csrf,admin}=permissions(r,cn);
 function limit(key:string,max:number,ms:number){const t=Date.now();r.tx(()=>{r.run('DELETE FROM rate_windows WHERE reset_at<=?',t);const v=r.one('SELECT count FROM rate_windows WHERE key=?',key);if(v&&Number(v.count)>=max)throw err(429,'Too many requests');if(v)r.run('UPDATE rate_windows SET count=count+1 WHERE key=?',key);else r.run('INSERT INTO rate_windows VALUES(?,?,?)',key,1,t+ms);});}
 // Reuse the persistent registry-backed rate limiter; report the real wait
 // time and one sanitized security event per blocked window.
 function loginLimit(key:string,max:number,reply:FastifyReply,kind:'network'|'account'){
  try{limit(key,max,300000)}catch(e){
   if((e as {statusCode?:number}).statusCode!==429)throw e;
   const row=r.one('SELECT reset_at FROM rate_windows WHERE key=?',key);
   const reset=Number(row?.reset_at??Date.now()+300000),mark='security:audit:'+digest(key);
   reply.header('Retry-After',String(Math.max(1,Math.ceil((reset-Date.now())/1000))));
   r.tx(()=>{if(!r.one('SELECT key FROM rate_windows WHERE key=?',mark)){r.run('INSERT INTO rate_windows VALUES(?,?,?)',mark,1,reset);r.audit(null,'auth.login_throttled',null,'failure',kind==='network'?'Network login limit reached':'Account login limit reached');}});
   throw e;
  }
 }
 // The cleanup is bounded by the session expiry index and is local to this
 // backend. A request to an expired token also revokes it immediately.
 let expiryTimer:ReturnType<typeof setInterval>|undefined;
 app.addHook('onReady',async()=>{
  expireSessions(r);
  expiryTimer=setInterval(()=>{try{expireSessions(r)}catch{app.log.warn('Session expiry cleanup will be retried')}},60000);
  expiryTimer.unref();
 });
 app.addHook('onClose',async()=>{if(expiryTimer)clearInterval(expiryTimer)});
 app.addHook('onRequest',async(req,reply)=>{reply.header('Cache-Control','no-store');reply.header('X-Request-ID',req.id);if(!['GET','HEAD','OPTIONS'].includes(req.method)){if(req.headers.origin!==c.origin)throw err(403,'Origin not allowed');limit('write:'+digest(req.ip),100,60000);}});
 app.setErrorHandler((error,req,reply)=>{const e=error as Error & {statusCode?:number};let status=e instanceof z.ZodError?400:e.statusCode??500;if(status<400||status>599)status=500;const code=({400:'INVALID_INPUT',401:'UNAUTHORIZED',403:'FORBIDDEN',404:'NOT_FOUND',409:'CONFLICT',429:'RATE_LIMITED',503:'BUSY'} as Record<number,string>)[status]??'INTERNAL_ERROR';try{r.run('INSERT INTO errors VALUES(?,?,?,?,?)',randomUUID(),req.id,code,req.routeOptions.url??'unknown',now());}catch{status=500;}if(status===401&&e.message==='Authentication required')reply.clearCookie(cn,co);reply.status(status).send({code,message:status===400?'Check submitted fields.':status>=500?'Request could not be completed.':e.message,requestId:req.id});});
 // Robots must be allowed to fetch the noindex directive; authentication still
 // protects privileged content. Do not publish a sitemap for this admin service.
 app.get('/robots.txt',async(_req,reply)=>reply.type('text/plain; charset=utf-8').send('User-agent: *\nAllow: /\n'));
 registerHealth(app,r);registerPosts(app,r,c,limit,pgDemo);registerWebsites(app,r,c,admin,limit,pgDemo,master);registerRecordDeletion(app,r,admin,limit);const masterRepository=registerMasterRepository(app,r,c,admin,limit,repositoryOptions);registerVersionUpdates(app,r,c,admin,limit,updatesOptions,masterRepository);
 if(master){app.addHook('onReady',async()=>master.init());app.addHook('onClose',async()=>master.close());}
 const recoveryMail=new RecoveryMailManager(c.path,c.recoveryMailPath);
 await recoveryMail.init();
 registerRecoverySettings(app,r,admin,limit,recoveryMail);
 registerPasswordRecovery(app,r,c.origin,limit,()=>sendRecovery??recoveryMail.mailer());
 app.post('/api/auth/login',async(req,reply)=>{
  loginLimit('login:ip:'+digest(req.ip),12,reply,'network');
  const parsed=z.object({email:z.string().trim().toLowerCase().pipe(z.email().max(254)),password:z.string().min(1).max(128)}).strict().safeParse(req.body);
  if(!parsed.success){r.audit(null,'auth.login',null,'failure','Invalid login fields');throw parsed.error;}
  const b=parsed.data,accountKey='login:account:'+digest(b.email);
  loginLimit(accountKey,5,reply,'account');
  const a=r.one("SELECT id,email,role,status,password_hash FROM accounts WHERE lower(email)=lower(?) AND role IN ('super_admin','viewer')",b.email);
  // Perform equivalent scrypt work for unknown accounts or missing hashes.
  const ok=await verifyPassword(b.password,typeof a?.password_hash==='string'?a.password_hash:null);
  if(!a||!ok||a.status!=='active'||!['super_admin','viewer'].includes(String(a.role))){
   r.audit(null,'auth.login',null,'failure','Invalid login');throw err(401,'Invalid credentials');
  }
  expireSessions(r);
  const s=token(),t=sessionCsrf(s),prior=req.cookies[cn],accountId=String(a.id);
  const issued=r.tx(()=>{
   // A password reset, account disable or role change during hashing must
   // never allow a new session using credentials that have just been revoked.
   const current=r.one('SELECT role,status,password_hash FROM accounts WHERE id=?',accountId);
   if(!current||current.status!=='active'||current.role!==a.role||current.password_hash!==a.password_hash)return false;
   if(validSessionToken(prior)){
    const old=r.one('SELECT account_id FROM sessions WHERE token_hash=?',digest(prior));
    if(old&&r.run('DELETE FROM sessions WHERE token_hash=?',digest(prior)).changes)r.audit(String(old.account_id),'auth.session_rotated',String(old.account_id),'success','Previous presented session revoked');
   }
   r.run('INSERT INTO sessions VALUES(?,?,?,?)',digest(s),accountId,Date.now()+c.sessionMinutes*60000,digest(t));
   r.run('DELETE FROM rate_windows WHERE key=?',accountKey);
   r.audit(accountId,'auth.login',accountId);
   return true;
  });
  if(!issued){r.audit(null,'auth.login',null,'failure','Credentials changed during authentication');throw err(401,'Invalid credentials');}
  reply.setCookie(cn,s,{...co,maxAge:c.sessionMinutes*60});
  return {user:{id:a.id,email:a.email,role:a.role},csrf:t};
 });
 app.post('/api/auth/csrf',async(req)=>{
  const a=session(req);if(!['super_admin','viewer'].includes(String(a.role)))throw err(403,'Access denied');
  // Repeated tab refreshes return the same CSRF for the same authenticated
  // session, while a fresh login always rotates the session and its CSRF.
  const s=req.cookies[cn]!,t=sessionCsrf(s);
  if(String(a.csrf_hash)!==digest(t))r.run('UPDATE sessions SET csrf_hash=? WHERE token_hash=?',digest(t),digest(s));
  return {user:{id:a.id,email:a.email,role:a.role},csrf:t};
 });
 app.post('/api/auth/logout',async(req,reply)=>{
  const a=session(req);csrf(req,a);
  r.tx(()=>{r.run('DELETE FROM sessions WHERE token_hash=?',digest(req.cookies[cn]!));r.audit(String(a.id),'auth.logout',String(a.id));});
  reply.clearCookie(cn,co);return {ok:true};
 });
 app.get('/api/dashboard',async req=>{
  admin(req);
  const counts=(table:string)=>r.all('SELECT status,COUNT(*) AS count FROM '+table+' GROUP BY status');
  const today=new Date().toISOString().slice(0,10);
  const start=new Date(Date.parse(today)-364*86400000).toISOString().slice(0,10);
  const end=new Date(Date.parse(today)+86400000).toISOString().slice(0,10);
  const dailyActivity=r.all(`
   SELECT substr(created_at,1,10) AS date, COUNT(*) AS count
   FROM audit_logs
   WHERE created_at >= ? AND created_at < ?
   GROUP BY substr(created_at,1,10) ORDER BY date
  `,start,end);
  return {
   websites:counts('websites'),
   owners:counts("accounts WHERE role='owner'"),
   databases:counts('databases'),
   jobs:counts('provisioning_jobs'),
   activityCalendar:{today,days:dailyActivity},
   activity:r.all('SELECT action,outcome,created_at FROM audit_logs ORDER BY created_at DESC LIMIT 8'),
   errors:r.all('SELECT code,route,created_at FROM errors ORDER BY created_at DESC LIMIT 8')
  };
 });
 const param=(req:FastifyRequest)=>z.uuid().parse((req.params as {id:string}).id);
 app.get('/api/owners',async(req)=>{admin(req);return r.all("SELECT a.id,a.email,a.status,a.created_at,COUNT(w.id) AS websites,(SELECT count(*) FROM managed_sites m JOIN websites w2 ON w2.id=m.website_id WHERE w2.owner_id=a.id) AS managed_websites FROM accounts a LEFT JOIN websites w ON w.owner_id=a.id WHERE a.role='owner' GROUP BY a.id ORDER BY a.created_at DESC LIMIT 500");});
 app.patch('/api/owners/:id',async(req)=>{const actor=admin(req,true),id=param(req),{status}=z.object({status:z.enum(['disabled','invited'])}).strict().parse(req.body);r.tx(()=>{if(!r.one("SELECT id FROM accounts WHERE id=? AND role='owner'",id))throw err(404,'Owner not found');if(r.one('SELECT m.website_id FROM managed_sites m JOIN websites w ON w.id=m.website_id WHERE w.owner_id=?',id))throw err(409,'Manage the owner within the website CMS');r.run('UPDATE accounts SET status=?,password_hash=NULL WHERE id=?',status,id);r.run('DELETE FROM sessions WHERE account_id=?',id);r.run('UPDATE invitations SET used_at=? WHERE account_id=? AND used_at IS NULL',now(),id);r.audit(actor,'owner.status',id,'success',status);});return {ok:true};});
 app.post('/api/owners/:id/invite',async(req)=>{const actor=admin(req,true),id=param(req);limit('invite:'+actor,20,60000);const t=token();r.tx(()=>{if(r.one('SELECT m.website_id FROM managed_sites m JOIN websites w ON w.id=m.website_id WHERE w.owner_id=?',id))throw err(409,'Managed owner credential is on website details');if(!r.one("SELECT id FROM accounts WHERE id=? AND role='owner' AND status='invited'",id))throw err(404,'Invited owner not found');r.run('UPDATE invitations SET used_at=? WHERE account_id=? AND used_at IS NULL',now(),id);r.run('INSERT INTO invitations VALUES(?,?,?,?,NULL)',randomUUID(),id,digest(t),Date.now()+86400000);r.audit(actor,'owner.invite',id);});return {token:t,expiresInHours:24};});
 app.post('/api/owners/activate',async(req)=>{limit('activate:'+digest(req.ip),10,300000);const b=z.object({token:z.string().min(40).max(60),password:z.string().min(16).max(128)}).strict().parse(req.body);const h=await hashPassword(b.password);r.tx(()=>{const i=r.one("SELECT i.* FROM invitations i JOIN accounts a ON a.id=i.account_id WHERE i.digest=? AND i.used_at IS NULL AND i.expires_at>? AND a.status='invited' AND a.role='owner'",digest(b.token),Date.now());if(!i)throw err(401,'Invalid invitation');r.run("UPDATE accounts SET status='active',password_hash=? WHERE id=?",h,String(i.account_id));r.run('UPDATE invitations SET used_at=? WHERE id=?',now(),String(i.id));r.audit(String(i.account_id),'owner.activate',String(i.account_id));});return {ok:true};});
 for(const table of ['domains','databases'] as const)app.get('/api/'+table,async(req)=>{admin(req);return r.all('SELECT d.*,w.name AS website FROM '+table+' d JOIN websites w ON w.id=d.website_id ORDER BY d.created_at DESC LIMIT 500');});
 app.patch('/api/domains/:id',async(req)=>{const actor=admin(req,true),id=param(req),{hostname}=z.object({hostname:z.string().trim().toLowerCase().regex(/^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/).or(z.literal(''))}).strict().parse(req.body);r.tx(()=>{if(!r.one('SELECT id FROM domains WHERE id=?',id))throw err(404,'Domain not found');if(hostname&&r.one('SELECT id FROM domains WHERE lower(hostname)=lower(?) AND id<>?',hostname,id))throw err(409,'Domain already registered');r.run('UPDATE domains SET hostname=?,status=? WHERE id=?',hostname||null,hostname?'unverified':'not_configured',id);r.audit(actor,'domain.update',id);});return {ok:true};});
 app.patch('/api/databases/:id',async(req)=>{const actor=admin(req,true),id=param(req),b=z.object({provider:z.enum(['unconfigured','postgresql','sqlite','neon','supabase']),reference:z.string().trim().max(80).regex(/^[a-zA-Z0-9_.-]*$/)}).strict().parse(req.body);if(b.provider==='unconfigured'&&b.reference)throw err(400,'Unconfigured database cannot have a reference');r.tx(()=>{if(!r.one('SELECT id FROM databases WHERE id=?',id))throw err(404,'Database record not found');if(r.one('SELECT d.id FROM databases d JOIN managed_sites m ON m.website_id=d.website_id WHERE d.id=?',id))throw err(409,'Managed database is read-only');if(pgDemo&&r.one('SELECT d.id FROM databases d JOIN demo_sites s ON s.website_id=d.website_id WHERE d.id=?',id))throw err(409,'Managed demo database metadata is read-only');r.run('UPDATE databases SET provider=?,reference=?,status=? WHERE id=?',b.provider,b.reference||null,b.provider==='unconfigured'?'not_configured':'pending',id);r.audit(actor,'database.metadata.update',id);});return {ok:true};});
 app.get('/api/settings',async(req)=>{admin(req);return {values:r.all('SELECT * FROM settings'),capabilities:{registry:r.postgres?'PostgreSQL - dedicated Super Admin registry':'SQLite - isolated local registry',independentDatabase:master?'Separate local PostgreSQL cluster per managed site':pgDemo?'Two configured local PostgreSQL demo databases':'Not configured',domainVerification:'Not configured',deployment:master?'Local full CMS template automation (no public hosting)':'Out of Phase One scope',rateLimiting:'Registry-backed',secureCookies:c.secure}};});
 app.patch('/api/settings',async(req)=>{const actor=admin(req,true),b=z.object({platformName:z.string().trim().min(2).max(100),demoContent:z.boolean()}).strict().parse(req.body);r.tx(()=>{r.run('UPDATE settings SET value=? WHERE key=?',b.platformName,'platformName');r.run('UPDATE settings SET value=? WHERE key=?',String(b.demoContent),'demoContent');r.audit(actor,'settings.update','platform');});return {ok:true};});
 app.get('/api/activity',async(req)=>{admin(req);return r.all('SELECT l.*,a.email AS actor FROM audit_logs l LEFT JOIN accounts a ON a.id=l.actor_id ORDER BY l.created_at DESC LIMIT 200');});
 app.get('/api/errors',async(req)=>{admin(req);return r.all('SELECT * FROM errors ORDER BY created_at DESC LIMIT 200');});
 return app;
}
