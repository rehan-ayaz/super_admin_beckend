import type {FastifyRequest} from 'fastify';
import type {Registry} from '../database/connection.js';
import {digest,safeEqual} from './crypto.js';
import {httpError as err} from '../middleware/resolve-website.js';

// Expiry is logged once, in the same transaction as revocation. Logs contain
// account IDs and counts only, never session or CSRF token material.
export function expireSessions(r:Registry,at=Date.now()){
 return r.tx(()=>{
  const accounts=r.all('SELECT account_id,COUNT(*) AS count FROM sessions WHERE expires_at<=? GROUP BY account_id',at);
  const removed=r.run('DELETE FROM sessions WHERE expires_at<=?',at);
  for(const a of accounts)r.audit(String(a.account_id),'auth.session_expired',String(a.account_id),'success','Expired sessions: '+String(a.count));
  return Number(removed.changes);
 });
}
export const validSessionToken=(s:unknown):s is string=>typeof s==='string'&&/^[A-Za-z0-9_-]{43}$/.test(s);
export function permissions(r:Registry,cn:string){
 function session(req:FastifyRequest){
  const s=req.cookies[cn];
  const a=validSessionToken(s)?r.one('SELECT a.id,a.role,a.email,a.status,s.csrf_hash,s.expires_at FROM sessions s JOIN accounts a ON a.id=s.account_id WHERE token_hash=?',digest(s)):null;
  if(!a)throw err(401,'Authentication required');
  if(Number(a.expires_at)<=Date.now()||a.status!=='active'){
   const expired=Number(a.expires_at)<=Date.now();
   r.tx(()=>{
    const removed=r.run('DELETE FROM sessions WHERE token_hash=?',digest(s!));
    if(removed.changes)r.audit(String(a.id),expired?'auth.session_expired':'auth.session_revoked',String(a.id),'success',expired?'Expired sessions: 1':'Account not active');
   });
   throw err(401,'Authentication required');
  }
  return a;
 }
 function csrf(req:FastifyRequest,a:ReturnType<typeof session>){
  const h=req.headers['x-csrf-token'];
  if(!validSessionToken(h)||!safeEqual(digest(h),String(a.csrf_hash))){
   r.audit(String(a.id),'auth.csrf_denied',String(a.id),'failure','Invalid request token');
   throw err(403,'Invalid request token');
  }
 }
 function admin(req:FastifyRequest,write=false){
  const a=session(req);
  if(a.role!=='super_admin'&&!(a.role==='viewer'&&!write)){
   r.audit(String(a.id),'auth.access_denied',String(a.id),'failure','Permission denied');
   throw err(403,'Access denied');
  }
  if(write)csrf(req,a);return String(a.id);
 }
 return {session,csrf,admin};
}
export type AdminGuard=ReturnType<typeof permissions>['admin'];
export type RateLimit=(key:string,max:number,ms:number)=>void;