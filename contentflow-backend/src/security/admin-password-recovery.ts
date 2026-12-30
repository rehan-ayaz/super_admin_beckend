import {z} from 'zod';
import type {Registry} from '../database/connection.js';
import {digest, hashPassword, token} from './crypto.js';

export const ADMIN_RECOVERY_TTL_MS=15*60*1000;
const validEmail=z.email().max(254).transform(value=>value.toLowerCase());
const validPassword=z.string().min(16).max(128);
const validToken=/^[A-Za-z0-9_-]{43}$/;
const unavailable=()=>new Error('Local admin recovery could not be completed.');

function auditFailure(r:Registry,action:string,detail:string){
 // Never log submitted email, token/digest, cookie, password or database error.
 r.audit(null,action,null,'failure',detail);
}

/**
 * The operator and email flows share the recovery table but use distinct token
 * digests. A token from one flow cannot be redeemed through the other.
 */
type Channel='operator'|'email';
function recoveryDigest(raw:string,channel:Channel){
 return digest(channel==='email'?'email:'+raw:raw);
}

export function issueAdminRecovery(r:Registry,email:string,channel:Channel='operator'):string{
 const parsed=validEmail.safeParse(email);
 if(!parsed.success){
  auditFailure(r,'auth.recovery.issue','Local recovery request rejected');
  throw unavailable();
 }
 const raw=token(),hashed=recoveryDigest(raw,channel);
 try{
  r.tx(()=>{
   const account=r.one("SELECT id FROM accounts WHERE lower(email)=lower(?) AND role='super_admin' AND status='active'",parsed.data);
   if(!account)throw unavailable();
   const id=String(account.id),time=Date.now();
   r.run('UPDATE admin_password_recovery_tokens SET revoked_at=? WHERE account_id=? AND used_at IS NULL AND revoked_at IS NULL',time,id);
   r.run('INSERT INTO admin_password_recovery_tokens(token_hash,account_id,created_at,expires_at) VALUES(?,?,?,?)',hashed,id,time,time+ADMIN_RECOVERY_TTL_MS);
   r.audit(id,'auth.recovery.issue',id,'success',channel==='email'?'Email recovery initiated':'Local operator recovery initiated');
  });
  return raw;
 }catch{
  auditFailure(r,'auth.recovery.issue','Local recovery request rejected');
  throw unavailable();
 }
}

function activeRecovery(r:Registry,hashed:string,time:number){
 return r.one("SELECT t.account_id,a.email FROM admin_password_recovery_tokens t JOIN accounts a ON a.id=t.account_id WHERE t.token_hash=? AND t.used_at IS NULL AND t.revoked_at IS NULL AND t.expires_at>? AND a.role='super_admin' AND a.status='active'",hashed,time);
}

/**
 * Redeem a valid token exactly once, checking its validity again after the asynchronous
 * password derivation and while holding the registry transaction. No mutable account or
 * recovery state is changed unless every operation (including audit) succeeds.
 */
export async function resetAdminPassword(r:Registry,raw:string,newPassword:string,channel:Channel='operator'):Promise<string>{
 if(!validToken.test(raw)||!validPassword.safeParse(newPassword).success){
  auditFailure(r,'auth.password_reset','Local password recovery rejected');
  throw unavailable();
 }
 const hashed=recoveryDigest(raw,channel);
 try{
  // Reject invalid tokens before deriving expensive password hashes.
  if(!activeRecovery(r,hashed,Date.now()))throw unavailable();
  const newHash=await hashPassword(newPassword);
  return r.tx(()=>{
   const time=Date.now(),recovery=activeRecovery(r,hashed,time);
   if(!recovery)throw unavailable();
   const id=String(recovery.account_id);
   const claimed=r.run('UPDATE admin_password_recovery_tokens SET used_at=? WHERE token_hash=? AND used_at IS NULL AND revoked_at IS NULL AND expires_at>?',time,hashed,time);
   if(Number(claimed.changes)!==1)throw unavailable();
   const changed=r.run("UPDATE accounts SET password_hash=? WHERE id=? AND role='super_admin' AND status='active'",newHash,id);
   if(Number(changed.changes)!==1)throw unavailable();
   r.run('DELETE FROM sessions WHERE account_id=?',id);
   r.run('UPDATE admin_password_recovery_tokens SET revoked_at=? WHERE account_id=? AND used_at IS NULL AND revoked_at IS NULL',time,id);
   r.audit(id,'auth.password_reset',id,'success',channel==='email'?'Email recovery; all sessions revoked':'Local operator recovery; all sessions revoked');
   return String(recovery.email);
  });
 }catch{
  auditFailure(r,'auth.password_reset','Local password recovery rejected');
  throw unavailable();
 }
}

/** Cancel an unfinished in-process recovery and invalidate its credential. */
export function cancelAdminRecovery(r:Registry,raw:string,channel:Channel='operator'):void{
 if(!validToken.test(raw))return;
 const hashed=recoveryDigest(raw,channel);
 r.tx(()=>{
  const row=r.one('SELECT account_id FROM admin_password_recovery_tokens WHERE token_hash=? AND used_at IS NULL AND revoked_at IS NULL',hashed);
  if(!row)return;
  const id=String(row.account_id);
  r.run('UPDATE admin_password_recovery_tokens SET revoked_at=? WHERE token_hash=? AND used_at IS NULL AND revoked_at IS NULL',Date.now(),hashed);
  r.audit(id,'auth.recovery.cancel',id,'failure',channel==='email'?'Email recovery cancelled':'Local operator recovery cancelled');
 });
}
