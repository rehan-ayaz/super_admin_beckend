import {test} from 'node:test';
import assert from 'node:assert/strict';
import {randomUUID} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {Registry,now} from '../src/database/connection.js';
import {digest,hashPassword,token,verifyPassword} from '../src/security/crypto.js';
import {ADMIN_RECOVERY_TTL_MS,cancelAdminRecovery,issueAdminRecovery,resetAdminPassword} from '../src/security/admin-password-recovery.js';

// All identities and passwords here are disposable synthetic test fixtures.
const original='fixture-old-long-password';
const replacement='fixture-new-long-password';
const secondPassword='fixture-second-long-password';
const adminEmail='admin-recovery@example.test';
async function fixture(){
 const r=new Registry(':memory:');r.migrate();
 const admin=randomUUID(),owner=randomUUID(),viewer=randomUUID(),disabled=randomUUID();
 const originalHash=await hashPassword(original);
 for(const [id,email,role,status] of [
  [admin,adminEmail,'super_admin','active'],
  [owner,'owner-recovery@example.test','owner','active'],
  [viewer,'viewer-recovery@example.test','viewer','active'],
  [disabled,'disabled-recovery@example.test','super_admin','disabled'],
 ] as const)r.run('INSERT INTO accounts VALUES(?,?,?,?,?,?)',id,email,originalHash,role,status,now());
 const session=(id:string)=>{
  const secret=token(),hash=digest(secret);
  r.run('INSERT INTO sessions VALUES(?,?,?,?)',hash,id,Date.now()+600000,digest(token()));
  return {secret,hash};
 };
 return {r,admin,owner,viewer,disabled,session};
}

test('local recovery excludes owners/viewers/disabled accounts and audits invalid attempts without supplied values',async()=>{
 const {r}=await fixture();
 try{
  const addresses=['owner-recovery@example.test','viewer-recovery@example.test','disabled-recovery@example.test','unknown-recovery@example.test','not-an-email'];
  for(const email of addresses)assert.throws(()=>issueAdminRecovery(r,email),/Local admin recovery/);
  assert.equal(r.all('SELECT * FROM admin_password_recovery_tokens').length,0);
  const logs=r.all("SELECT * FROM audit_logs WHERE action='auth.recovery.issue' AND outcome='failure'");
  assert.equal(logs.length,addresses.length);
  const serialized=JSON.stringify(logs);
  for(const email of addresses)assert.equal(serialized.includes(email),false);
 }finally{r.close();}
});

test('recovery token hash only, 15-minute expiry, replacement, single use, password update and per-account session revocation',async()=>{
 const {r,admin,owner,viewer,session}=await fixture();
 try{
  const before=Date.now(),first=issueAdminRecovery(r,adminEmail.toUpperCase());
  const firstRecord=r.one('SELECT * FROM admin_password_recovery_tokens WHERE token_hash=?',digest(first))!;
  assert.equal(firstRecord.account_id,admin);
  assert.equal(Number(firstRecord.expires_at)-Number(firstRecord.created_at),ADMIN_RECOVERY_TTL_MS);
  assert.ok(Number(firstRecord.created_at)>=before);
  assert.equal(JSON.stringify(firstRecord).includes(first),false);
  const latest=issueAdminRecovery(r,adminEmail);
  assert.notEqual(r.one('SELECT revoked_at FROM admin_password_recovery_tokens WHERE token_hash=?',digest(first))!.revoked_at,null);
  const adminSessions=[session(admin),session(admin)],ownerSession=session(owner),viewerSession=session(viewer);
  await assert.rejects(resetAdminPassword(r,first,replacement),/Local admin recovery/);
  assert.equal(r.all('SELECT * FROM sessions WHERE account_id=?',admin).length,adminSessions.length);
  await assert.rejects(resetAdminPassword(r,latest,'too-short'),/Local admin recovery/);
  await assert.rejects(resetAdminPassword(r,latest,'a'.repeat(129)),/Local admin recovery/);
  assert.equal(r.one('SELECT used_at FROM admin_password_recovery_tokens WHERE token_hash=?',digest(latest))!.used_at,null);
  // Insert synthetic additional outstanding token to verify all other pending tokens
  // are revoked even if another local process created a record before this reset.
  const other=token(),time=Date.now();
  r.run('INSERT INTO admin_password_recovery_tokens(token_hash,account_id,created_at,expires_at) VALUES(?,?,?,?)',digest(other),admin,time,time+ADMIN_RECOVERY_TTL_MS);
  await resetAdminPassword(r,latest,replacement);
  const hash=String(r.one('SELECT password_hash FROM accounts WHERE id=?',admin)!.password_hash);
  assert.equal(await verifyPassword(original,hash),false);
  assert.equal(await verifyPassword(replacement,hash),true);
  assert.equal(r.all('SELECT * FROM sessions WHERE account_id=?',admin).length,0);
  assert.ok(r.one('SELECT token_hash FROM sessions WHERE token_hash=?',ownerSession.hash));
  assert.ok(r.one('SELECT token_hash FROM sessions WHERE token_hash=?',viewerSession.hash));
  assert.notEqual(r.one('SELECT used_at FROM admin_password_recovery_tokens WHERE token_hash=?',digest(latest))!.used_at,null);
  assert.notEqual(r.one('SELECT revoked_at FROM admin_password_recovery_tokens WHERE token_hash=?',digest(other))!.revoked_at,null);
  await assert.rejects(resetAdminPassword(r,latest,secondPassword),/Local admin recovery/);
  await assert.rejects(resetAdminPassword(r,other,secondPassword),/Local admin recovery/);
  const logs=JSON.stringify(r.all('SELECT * FROM audit_logs'));
  for(const secret of [original,replacement,secondPassword,first,latest,other,...adminSessions.map(s=>s.secret),ownerSession.secret,viewerSession.secret,digest(first),digest(latest),digest(other),adminEmail])assert.equal(logs.includes(secret),false);
  assert.equal(r.all("SELECT * FROM audit_logs WHERE action='auth.password_reset' AND outcome='success'").length,1);
  assert.equal(r.all("SELECT * FROM audit_logs WHERE action='auth.password_reset' AND outcome='failure'").length,5);
 }finally{r.close();}
});

test('expired, cancelled, malformed and account-ineligible tokens cannot reset a password',async()=>{
 const {r,admin,session}=await fixture();
 try{
  const expired=issueAdminRecovery(r,adminEmail),time=Date.now();
  r.run('UPDATE admin_password_recovery_tokens SET created_at=?,expires_at=? WHERE token_hash=?',time-ADMIN_RECOVERY_TTL_MS-1000,time-1000,digest(expired));
  const existing=session(admin);
  await assert.rejects(resetAdminPassword(r,expired,replacement),/Local admin recovery/);
  const cancelled=issueAdminRecovery(r,adminEmail);cancelAdminRecovery(r,cancelled);
  await assert.rejects(resetAdminPassword(r,cancelled,replacement),/Local admin recovery/);
  await assert.rejects(resetAdminPassword(r,'malformed-token',replacement),/Local admin recovery/);
  const ineligible=issueAdminRecovery(r,adminEmail);r.run("UPDATE accounts SET role='owner' WHERE id=?",admin);
  await assert.rejects(resetAdminPassword(r,ineligible,replacement),/Local admin recovery/);
  assert.ok(r.one('SELECT token_hash FROM sessions WHERE token_hash=?',existing.hash));
  assert.equal(await verifyPassword(original,String(r.one('SELECT password_hash FROM accounts WHERE id=?',admin)!.password_hash)),true);
  assert.equal(r.all("SELECT * FROM audit_logs WHERE action='auth.password_reset' AND outcome='success'").length,0);
  assert.equal(r.all("SELECT * FROM audit_logs WHERE action='auth.recovery.cancel' AND outcome='failure'").length,1);
 }finally{r.close();}
});

test('concurrent redemption of the same token commits exactly one reset',async()=>{
 const {r,admin}=await fixture();
 try{
  const issued=issueAdminRecovery(r,adminEmail);
  const result=await Promise.allSettled([resetAdminPassword(r,issued,replacement),resetAdminPassword(r,issued,secondPassword)]);
  assert.equal(result.filter(x=>x.status==='fulfilled').length,1);
  assert.equal(result.filter(x=>x.status==='rejected').length,1);
  assert.notEqual(r.one('SELECT used_at FROM admin_password_recovery_tokens WHERE token_hash=?',digest(issued))!.used_at,null);
  assert.equal(r.all("SELECT * FROM audit_logs WHERE action='auth.password_reset' AND outcome='success'").length,1);
 }finally{r.close();}
});

test('interactive CLI refuses non-TTY execution before opening the registry',()=>{
 const result=spawnSync(process.execPath,['--import','tsx','src/scripts/admin-password-recovery.ts'],{encoding:'utf8',input:'',env:{...process.env,SUPER_ADMIN_DB_PATH:':memory:'}});
 assert.equal(result.status,1);
 assert.match(result.stderr,/interactive console/);
 assert.equal(result.stdout,'');
});
