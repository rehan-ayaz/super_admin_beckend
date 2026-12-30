import assert from 'node:assert/strict';
import {createServer} from 'node:tls';
import {readFileSync,mkdtempSync,rmSync} from 'node:fs';
import {join,resolve,sep} from 'node:path';
import {randomUUID} from 'node:crypto';
import {setTimeout as sleep} from 'node:timers/promises';
import {Registry,now} from '../src/database/connection.js';
import {buildApp} from '../src/app.js';
import {digest,hashPassword} from '../src/security/crypto.js';

const root=resolve('../.local/recovery-smtp-audit-20261229/tls-fixture');
const dir=mkdtempSync(join(root,'smtp-e2e-'));
const registryPath=join(dir,'registry.sqlite');
const email='fixture-admin@example.test',oldPassword='Test-Old-Password-82!',newPassword='Fresh-Admin-Credential-93!',smtpUser='fixture-smtp',smtpPassword='Fixture-SMTP-Password-74!';
const origin=process.env.SUPER_ADMIN_TEST_ORIGIN||'http://127.0.0.1:3002';
const messages:string[]=[];
let failDelivery=false,connections=0;
const server=createServer({key:readFileSync(join(root,'server.key')),cert:readFileSync(join(root,'server.crt')),minVersion:'TLSv1.2'},socket=>{
 connections++;socket.setEncoding('utf8');
 socket.write('220 localhost fixture ESMTP\r\n');
 let buffer='',auth=false,data=false,content='',authChallenge=false;
 function authenticate(value:string){
  auth=Buffer.from(value,'base64').toString('utf8')==='\0'+smtpUser+'\0'+smtpPassword;
  socket.write(auth?'235 2.7.0 Authentication successful\r\n':'535 5.7.8 Authentication failed\r\n');
 }
 socket.on('data',part=>{
  buffer+=part;
  while(buffer.includes('\r\n')){
   const i=buffer.indexOf('\r\n'),line=buffer.slice(0,i);buffer=buffer.slice(i+2);
   if(data){if(line==='.') {data=false;messages.push(content);content='';socket.write('250 2.0.0 Accepted\r\n')}else content+=line+'\r\n';continue}
   if(authChallenge){authChallenge=false;authenticate(line);continue}
   if(/^EHLO /i.test(line))socket.write('250-localhost\r\n250-AUTH PLAIN\r\n250 SIZE 1048576\r\n');
   else if(/^AUTH PLAIN /i.test(line))authenticate(line.slice(11));
   else if(/^AUTH PLAIN$/i.test(line)){authChallenge=true;socket.write('334 \r\n')}
   else if(/^QUIT$/i.test(line)){socket.end('221 Bye\r\n')}
   else if(/^MAIL FROM:/i.test(line))socket.write(auth?'250 Sender OK\r\n':'530 Authentication required\r\n');
   else if(/^RCPT TO:/i.test(line))socket.write(auth&&!failDelivery?'250 Recipient OK\r\n':'550 Rejected\r\n');
   else if(/^DATA$/i.test(line)){data=true;content='';socket.write('354 End with dot\r\n')}
   else if(/^RSET$/i.test(line))socket.write('250 OK\r\n');
   else socket.write('250 OK\r\n');
  }
 });
 socket.on('error',()=>{});
});
server.on('tlsClientError',()=>{});
let r:Registry|undefined,app:Awaited<ReturnType<typeof buildApp>>|undefined;
const config={path:registryPath,origin,secure:false,port:4002,host:'127.0.0.1' as const,sessionMinutes:60,localStagingDomain:'localhost' as const};
try{
 await new Promise<void>((ok,fail)=>{server.once('error',fail);server.listen(465,'127.0.0.1',ok)});
 r=new Registry(registryPath);r.migrate();
 const id=randomUUID();
 r.run("INSERT INTO accounts VALUES(?,?,?,'super_admin','active',?)",id,email,await hashPassword(oldPassword),now());
 app=await buildApp(r,config as Parameters<typeof buildApp>[1]);
 const post=(path:string,payload:object,headers:Record<string,string>={})=>app!.inject({method:'POST',url:'/api/'+path,headers:{origin,...headers},payload});
 const get=(path:string,headers:Record<string,string>={})=>app!.inject({method:'GET',url:'/api/'+path,headers});
 const login=async(password:string)=>{
  const out=await post('auth/login',{email,password});assert.equal(out.statusCode,200);
  return {cookie:String(out.headers['set-cookie']).split(';')[0]!, 'x-csrf-token':out.json().csrf as string};
 };
 const smtp={host:'localhost',port:465,from:'fixture-sender@example.test',user:smtpUser,password:smtpPassword};
 assert.equal((await post('auth/forgot-password',{email})).statusCode,503);
 assert.equal((await get('settings/recovery-email')).statusCode,401);
 const auth=await login(oldPassword);
 assert.equal((await get('settings/recovery-email',auth)).json().status,'not_configured');
 assert.equal((await post('settings/recovery-email',{smtp,currentPassword:oldPassword},{cookie:auth.cookie})).statusCode,403);
 assert.equal((await post('settings/recovery-email',{smtp,currentPassword:'wrong'},auth)).statusCode,403);
 assert.equal(connections,0);
 const setup=await post('settings/recovery-email',{smtp,currentPassword:oldPassword},auth);
 assert.equal(setup.statusCode,200,setup.body);
 assert.equal(setup.json().status,'verified');
 assert.equal(messages.length,1);
 assert.ok(messages[0]!.includes('email connection test'));
 const protectedConfig=readFileSync(join(dir,'super-admin-recovery.smtp.dpapi'),'utf8');
 assert.match(protectedConfig,/^CF_SMTP_V1:/);
 for(const value of [smtpPassword,smtpUser,oldPassword])assert.ok(!protectedConfig.includes(value)&&!setup.body.includes(value));
 const failed=await post('settings/recovery-email',{smtp:{...smtp,password:'wrong'},currentPassword:oldPassword},auth);
 assert.equal(failed.statusCode,409);assert.equal(readFileSync(join(dir,'super-admin-recovery.smtp.dpapi'),'utf8'),protectedConfig);
 await app.close();
 app=await buildApp(r,config as Parameters<typeof buildApp>[1]);
 assert.equal((await get('settings/recovery-email',auth)).json().status,'configured');
 assert.equal((await post('auth/forgot-password',{email:'unknown@example.test'})).statusCode,202);
 assert.equal(messages.length,1);
 const sent=await post('auth/forgot-password',{email});
 assert.equal(sent.statusCode,202);
 for(let i=0;i<100&&messages.length<2;i++)await sleep(50);
 assert.equal(messages.length,2);
 const body=messages[1]!.replace(/=\r\n/g,'').replace(/=([0-9A-F]{2})/g,(_,hex)=>String.fromCharCode(parseInt(hex,16)));
 const link=body.match(/http:\/\/127\.0\.0\.1:\d+\/reset-password#([A-Za-z0-9_-]{43})/);
 assert.ok(link,'SMTP email must contain usable reset URL');
 const token=link![1]!;
 assert.ok(!sent.body.includes(token));
 assert.equal(r.one('SELECT token_hash FROM admin_password_recovery_tokens')!.token_hash,digest('email:'+token));
 assert.equal((await post('auth/reset-password',{token,password:newPassword})).statusCode,200);
 assert.equal((await post('auth/reset-password',{token,password:newPassword})).statusCode,400);
 assert.equal((await get('settings/recovery-email',auth)).statusCode,401);
 assert.equal((await post('auth/login',{email,password:oldPassword})).statusCode,401);
 const newAuth=await login(newPassword);
 for(let i=0;i<100&&messages.length<3;i++)await sleep(50);
 assert.equal(messages.length,3);
 failDelivery=true;
 assert.equal((await post('auth/forgot-password',{email})).statusCode,202);
 for(let i=0;i<100;i++){
  if((await get('settings/recovery-email',newAuth)).json().status==='delivery_failed')break;
  await sleep(50)
 }
 assert.equal((await get('settings/recovery-email',newAuth)).json().status,'delivery_failed');
 assert.ok(r.one('SELECT token_hash FROM admin_password_recovery_tokens WHERE used_at IS NULL AND revoked_at IS NOT NULL'));
 const logs=JSON.stringify(r.all('SELECT * FROM audit_logs'));
 for(const secret of [smtpPassword,oldPassword,newPassword,token])assert.ok(!logs.includes(secret));
 console.log('PASS: real TLS SMTP AUTH, test email, DPAPI persistence/restart, invalid setup preservation, one-time reset email, session revocation, new login, failed delivery revocation and sanitized audit.');
 if(process.env.SUPER_ADMIN_TEST_ORIGIN){
  const {chromium}=await import('../../contentflow-frontend/node_modules/playwright-core/index.mjs');
  r.run('DELETE FROM rate_windows'); // disposable fixture only
  failDelivery=false;
  const browser=await chromium.launch({executablePath:'C:/Program Files/Google/Chrome/Application/chrome.exe',headless:true});
  try{
   const page=await browser.newPage({viewport:{width:1440,height:900},serviceWorkers:'block'});
   await page.route('http://127.0.0.1:4002/api/**',async route=>{
    const req=route.request(),u=new URL(req.url());
    const out=await app!.inject({method:req.method(),url:u.pathname+u.search,headers:await req.allHeaders(),payload:req.postData()??undefined});
    const headers=Object.fromEntries(Object.entries(out.headers).filter(([name,value])=>value!==undefined&&name!=='content-length').map(([name,value])=>[name,Array.isArray(value)?value.join(', '):String(value)]));
    await route.fulfill({status:out.statusCode,headers,body:out.body})
   });
   const signIn=async(value:string)=>{
    await page.getByLabel('Email address').waitFor();
    await page.getByLabel('Email address').fill(email);
    await page.getByLabel('Password',{exact:true}).fill(value);
    await page.getByRole('button',{name:'Sign in',exact:true}).click();
    await page.getByRole('heading',{name:'Registered websites'}).waitFor()
   };
   await page.goto(origin);
   await signIn(newPassword);
   await page.locator('.cf-sidebar').getByRole('button',{name:'Settings',exact:true}).click();
   await page.getByRole('heading',{name:'Password recovery email'}).waitFor();
   await page.getByRole('button',{name:'Reconfigure SMTP'}).click();
   const settings=page.locator('.recovery-email-settings');
   await settings.getByLabel('SMTP server').fill(smtp.host);
   await settings.getByLabel('SMTP port').selectOption('465');
   await settings.getByLabel('Sender email').fill(smtp.from);
   await settings.getByLabel('SMTP username').fill(smtpUser);
   await settings.getByLabel('SMTP password or app password').fill(smtpPassword);
   await settings.getByLabel('Current Super Admin password').fill(newPassword);
   await settings.getByRole('button',{name:'Save & send test email'}).click();
   await settings.getByText('Settings saved. Your SMTP provider accepted the test email.',{exact:false}).waitFor();
   assert.equal(await settings.locator('input[type=password]').count(),0);
   const before=messages.length;
   await page.getByRole('button',{name:'Sign out',exact:true}).click();
   await page.getByRole('button',{name:'Forgot Password?'}).click();
   await page.getByLabel('Email address').fill(email);
   await page.getByRole('button',{name:'Send reset link'}).click();
   await page.getByRole('status').filter({hasText:'If an eligible account exists'}).waitFor();
   for(let i=0;i<100&&messages.length===before;i++)await sleep(50);
   assert.equal(messages.length,before+1);
   const decoded=messages.at(-1)!.replace(/=\r\n/g,'').replace(/=([0-9A-F]{2})/g,(_,hex)=>String.fromCharCode(parseInt(hex,16)));
   const resetUrl=decoded.match(/http:\/\/127\.0\.0\.1:\d+\/reset-password#[A-Za-z0-9_-]{43}/)?.[0];
   assert.ok(resetUrl);
   assert.equal(new URL(resetUrl).origin,origin);
   await page.goto(resetUrl);
   await page.getByRole('heading',{name:'Set a new password'}).waitFor();
   const later='Another-Admin-Credential-73!';
   assert.equal(await page.getByLabel('New password',{exact:true}).getAttribute('autocomplete'),'new-password');
   await page.getByLabel('New password',{exact:true}).fill(later);
   await page.getByLabel('Confirm new password').fill(later);
   await page.getByRole('button',{name:'Reset password'}).click();
   await page.getByRole('status').filter({hasText:'Password changed'}).waitFor();
   assert.equal(new URL(page.url()).hash,'');
   await page.getByRole('button',{name:'Back to sign in'}).click();
   await signIn(later);
   console.log('PASS: browser settings, real TLS test email, forgot password, actual received reset link, fragment removal, password reset, and new browser login.');
  }finally{await browser.close()}
 }

}finally{
 if(app)await app.close();if(r)r.close();
 await new Promise<void>(ok=>server.close(()=>ok()));
 if(resolve(dir).startsWith(root+sep))rmSync(dir,{recursive:true,force:true});
}
