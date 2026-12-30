import type {FastifyInstance} from 'fastify';
import {z} from 'zod';
import type {Registry} from '../database/connection.js';
import type {RateLimit} from '../security/permissions.js';
import {digest} from '../security/crypto.js';
import {cancelAdminRecovery,issueAdminRecovery,resetAdminPassword} from '../security/admin-password-recovery.js';
import type {RecoveryMail} from '../services/recovery-mail.js';

const requestSchema=z.object({
 email:z.string().trim().toLowerCase().pipe(z.email().max(254))
}).strict();
const resetSchema=z.object({
 token:z.string().regex(/^[A-Za-z0-9_-]{43}$/),
 password:z.string().min(16).max(128)
}).strict();

const generic={message:'If an eligible account exists, a password reset link will be sent to that email address.'};
const invalid={message:'This reset link is invalid or has expired. Request a new link.'};

function strongPassword(password:string){
 return /[A-Z]/.test(password)&&/[a-z]/.test(password)&&/[0-9]/.test(password)
  &&/[^a-zA-Z0-9\s]/.test(password)&&!/(.)\1{5}/u.test(password)
  &&!/(password|qwerty|123456|contentflow)/i.test(password);
}

export function registerPasswordRecovery(app:FastifyInstance,r:Registry,origin:string,limit:RateLimit,getMailer:()=>RecoveryMail|undefined){
 const pending=new Set<Promise<void>>();
 app.addHook('onClose',async()=>{await Promise.allSettled(pending)});
 function deliver(to:string,subject:string,text:string,onFailure?:()=>void){
  const send=getMailer();
  if(!send)return;
  const task=Promise.resolve().then(()=>send(to,subject,text)).catch(()=>{
   onFailure?.();
   r.audit(null,'auth.recovery.delivery',null,'failure','Recovery email delivery failed');
  }).finally(()=>pending.delete(task));
  pending.add(task);
  // A failed audit write must not expose delivery details or reject a completed reset.
  void task.catch(()=>app.log.error('Could not record recovery delivery failure'));
 }

 app.post('/api/auth/forgot-password',async(req,reply)=>{
  const windowMs=15*60*1000;
  limit('recovery:request:ip:'+digest(req.ip),10,windowMs);
  const {email}=requestSchema.parse(req.body);
  if(!getMailer())return reply.code(503).send({message:'Recovery email is not configured. Enable it in Super Admin Settings or contact your local administrator.'});
  try{
   limit('recovery:request:email:'+digest(email),3,windowMs);
  }catch(error){
   if((error as {statusCode?:number}).statusCode!==429)throw error;
   return reply.code(202).send(generic);
  }
  const account=r.one("SELECT email FROM accounts WHERE lower(email)=lower(?) AND role='super_admin' AND status='active'",email);
  if(account){
   const address=String(account.email);
   const token=issueAdminRecovery(r,address,'email');
   const link=new URL('/reset-password',origin);
   // The fragment never goes to the web server, access logs or Referer headers.
   link.hash=token;
   deliver(address,'Reset your ContentFlow Super Admin password',
    'Use this one-time link within 15 minutes to reset your Super Admin password.\n\n'+link.href+
    '\n\nIf this is a local reset link, open it on the computer running Super Admin. If you did not request this, ignore this email.',()=>cancelAdminRecovery(r,token,'email'));
  }
  return reply.code(202).send(generic);
 });

 app.post('/api/auth/reset-password',async(req,reply)=>{
  limit('recovery:reset:ip:'+digest(req.ip),10,15*60*1000);
  const input=resetSchema.safeParse(req.body);
  if(!input.success){
   if(input.error.issues.some(issue=>issue.path[0]==='token'))return reply.code(400).send(invalid);
   return reply.code(400).send({message:'Use a password of 16 to 128 characters.'});
  }
  const {token,password}=input.data;
  if(!strongPassword(password))return reply.code(400).send({
   message:'Use uppercase and lowercase letters, a number and a symbol. Avoid common passwords and repeated characters.'
  });
  let email:string;
  try{
   email=await resetAdminPassword(r,token,password,'email');
  }catch{
   return reply.code(400).send(invalid);
  }
  deliver(email,'Your ContentFlow Super Admin password was changed',
   'Your Super Admin password was changed and all existing sessions were signed out. If you did not make this change, contact your administrator immediately.');
  return {message:'Password changed. Sign in with your new password.'};
 });
}
