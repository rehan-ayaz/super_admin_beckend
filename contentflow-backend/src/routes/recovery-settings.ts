import type {FastifyInstance} from 'fastify';
import {z} from 'zod';
import type {Registry} from '../database/connection.js';
import type {AdminGuard,RateLimit} from '../security/permissions.js';
import {digest,verifyPassword} from '../security/crypto.js';
import {RecoveryMailManager,smtpSchema} from '../services/recovery-mail.js';

const schema=z.object({smtp:smtpSchema,currentPassword:z.string().min(1).max(128)}).strict();
const forbidden=()=>Object.assign(Error('Current password verification or session expired.'),{statusCode:403});
export function registerRecoverySettings(app:FastifyInstance,r:Registry,admin:AdminGuard,limit:RateLimit,mail:RecoveryMailManager){
 app.get('/api/settings/recovery-email',async req=>{
  const actor=admin(req);
  if(!r.one("SELECT id FROM accounts WHERE id=? AND role='super_admin' AND status='active'",actor))throw forbidden();
  return mail.status();
 });
 app.post('/api/settings/recovery-email',async req=>{
  const actor=admin(req,true);
  limit('recovery:settings:'+digest(actor),5,15*60*1000);
  const {smtp,currentPassword}=schema.parse(req.body);
  const account=r.one("SELECT id,email,password_hash FROM accounts WHERE id=? AND role='super_admin' AND status='active'",actor);
  if(!account||!await verifyPassword(currentPassword,String(account.password_hash))){
   r.audit(actor,'auth.recovery.smtp_configure',null,'failure','Current password verification failed');
   throw forbidden();
  }
  const assertAuthorized=()=>{
   try{
    if(admin(req,true)!==actor)throw forbidden();
    const current=r.one("SELECT email,password_hash FROM accounts WHERE id=? AND role='super_admin' AND status='active'",actor);
    if(!current||current.email!==account.email||current.password_hash!==account.password_hash)throw forbidden();
   }catch{throw forbidden()}
  };
  try{
   assertAuthorized();
   await mail.configure(smtp,String(account.email),assertAuthorized);
   r.audit(actor,'auth.recovery.smtp_configure',null,'success','SMTP authenticated and test message accepted');
   return mail.status();
  }catch(e){
   r.audit(actor,'auth.recovery.smtp_configure',null,'failure','SMTP configuration or test failed');
   throw e;
  }
 });
}
