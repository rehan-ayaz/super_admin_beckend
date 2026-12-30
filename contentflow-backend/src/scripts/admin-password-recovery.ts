import {emitKeypressEvents} from 'node:readline';
import {openRegistry} from '../database/connection.js';
import {config} from '../config/environment.js';
import {ADMIN_RECOVERY_TTL_MS, cancelAdminRecovery, issueAdminRecovery, resetAdminPassword} from '../security/admin-password-recovery.js';

type Key={name?:string;ctrl?:boolean;meta?:boolean};
const stdin=process.stdin,stdout=process.stdout;

/** Raw TTY entry: no echoed keystrokes, password in argv, piped input, or transcript. */
function hiddenPrompt(prompt:string,timeoutMs?:number):Promise<string>{
 return new Promise((resolve,reject)=>{
  const previousRaw=stdin.isRaw;
  let value='',settled=false,timer:ReturnType<typeof setTimeout>|undefined;
  const finish=(cancelled:boolean)=>{
   if(settled)return;
   settled=true;
   if(timer)clearTimeout(timer);
   stdin.off('keypress',onKey);
   stdin.off('end',onEnd);
   stdin.setRawMode(previousRaw);
   stdin.pause();
   stdout.write('\n');
   if(cancelled){value='';reject(new Error('Local operator recovery cancelled.'));}
   else{const result=value;value='';resolve(result);}
  };
  const onEnd=()=>finish(true);
  const onKey=(str:string|undefined,key:Key)=>{
   if(key?.ctrl&&(key.name==='c'||key.name==='d')){finish(true);return;}
   if(key?.name==='return'||key?.name==='enter'){finish(false);return;}
   if(key?.name==='backspace'){value=Array.from(value).slice(0,-1).join('');return;}
   if(!key?.ctrl&&!key?.meta&&typeof str==='string'&&!/[\r\n\x00-\x1f\x7f]/.test(str)&&value.length+str.length<=254)value+=str;
  };
  stdout.write(prompt);
  emitKeypressEvents(stdin);
  stdin.on('keypress',onKey);
  stdin.once('end',onEnd);
  stdin.setRawMode(true);
  stdin.resume();
  if(timeoutMs!==undefined)timer=setTimeout(()=>finish(true),Math.max(1,timeoutMs));
 });
}

async function main(){
 // Access is intentionally restricted to whoever has the Windows account's
 // trusted local console and filesystem access to the isolated registry.
 // Do not create an HTTP route or accept password/token via argv, env, or pipe.
 if(!stdin.isTTY||!stdout.isTTY||!process.stderr.isTTY||process.argv.length!==2){
  process.stderr.write('Run the local recovery command in an interactive console without arguments or redirected input/output.\n');
  process.exitCode=1;
  return;
 }
 const r=openRegistry(config());
 let raw:string|undefined;
 let issueAttempted=false;
 try{
  r.assertReady();
  if(!r.hasRecoveryTable()){
   stdout.write('Recovery migration required; run the approved local database migration first.\n');
   process.exitCode=1;
   return;
  }
  stdout.write('Local Super Admin recovery. Credentials are never displayed. This operation revokes all of the selected account’s sessions.\n');
  const email=await hiddenPrompt('Active Super Admin email (hidden): ');
  const approval=await hiddenPrompt('Type RESET to authorize local password recovery (hidden): ');
  if(approval!=='RESET'){r.audit(null,'auth.recovery.cancel',null,'failure','Local operator recovery not confirmed');process.exitCode=1;return;}
  issueAttempted=true;
  raw=issueAdminRecovery(r,email.trim());
  const deadline=Date.now()+ADMIN_RECOVERY_TTL_MS;
  stdout.write('Recovery authorized for 15 minutes. Enter a new password of 16–128 characters.\n');
  const password=await hiddenPrompt('New password (hidden): ',deadline-Date.now());
  const confirmation=await hiddenPrompt('Confirm new password (hidden): ',deadline-Date.now());
  if(password!==confirmation)throw new Error('Password confirmation did not match.');
  await resetAdminPassword(r,raw,password);
  raw=undefined;
  stdout.write('Password reset completed. All existing sessions revoked. Sign in with the new password.\n');
 }catch{
  if(raw){try{cancelAdminRecovery(r,raw);}catch{/* Never emit database errors or secret values. */}}
  else if(!issueAttempted){try{r.audit(null,'auth.recovery.cancel',null,'failure','Local operator recovery interrupted');}catch{/* No secret-bearing diagnostic. */}}
  process.stderr.write('Local recovery did not complete. Check account status, matching password of 16–128 characters, and recovery expiry; retry from a trusted local console.\n');
  process.exitCode=1;
 }finally{
  r.close();
 }
}
main().catch(()=>{process.stderr.write('Local recovery unavailable. Check the approved isolated registry configuration.\n');process.exitCode=1;});
