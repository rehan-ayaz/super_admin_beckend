import {existsSync,readFileSync,writeFileSync,renameSync,unlinkSync} from 'node:fs';
import {dirname,join} from 'node:path';
import {randomUUID} from 'node:crypto';
import nodemailer from 'nodemailer';
import {z} from 'zod';
import {WindowsDpapiVault,type GitHubAuthorizationVault} from '../modules/updates/github-authorization.js';

export const smtpSchema=z.object({
 host:z.string().trim().toLowerCase().max(253).regex(/^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$/),
 port:z.union([z.literal(465),z.literal(587),z.literal(2525)]),
 from:z.email().max(254),
 user:z.string().trim().min(1).max(320),
 password:z.string().min(1).max(1024)
}).strict();
type SmtpConfig=z.infer<typeof smtpSchema>;
export type RecoveryMail = (to:string,subject:string,text:string)=>Promise<void>;
type Transport={verify:()=>Promise<unknown>;send:RecoveryMail};
type Options={vault?:GitHubAuthorizationVault;transport?:(config:SmtpConfig)=>Transport};
type Status='not_configured'|'configured'|'verified'|'delivery_failed'|'storage_error';

function makeTransport({host,port,from,user,password}:SmtpConfig):Transport{
 const transport=nodemailer.createTransport({
  host,port,secure:port===465,requireTLS:true,auth:{user,pass:password},
  tls:{rejectUnauthorized:true,minVersion:'TLSv1.2'},
  connectionTimeout:10000,greetingTimeout:10000,socketTimeout:15000,
  disableFileAccess:true,disableUrlAccess:true
 });
 return {
  verify:()=>transport.verify(),
  send:async(to,subject,text)=>{
   const result=await transport.sendMail({from,to,subject,text});
   if(!result.accepted.length)throw new Error('Delivery rejected');
  }
 };
}

/** The local registry's SMTP configuration is a Windows CurrentUser-protected file.
 * Never return credentials, transport responses or SMTP error details to clients.
 * An old explicitly configured file remains supported, but new setup never writes plaintext.
 */
export class RecoveryMailManager{
 private readonly path?:string;
 private readonly vault:GitHubAuthorizationVault;
 private readonly transport:(config:SmtpConfig)=>Transport;
 private current?:Transport;
 private state:Status='not_configured';
 private lastAccepted:string|null=null;
 private configuring=false;
 constructor(registryPath:string,private readonly legacyPath?:string,options:Options={}){
  if(registryPath!==':memory:')this.path=join(dirname(registryPath),'super-admin-recovery.smtp.dpapi');
  this.vault=options.vault??new WindowsDpapiVault();
  this.transport=options.transport??makeTransport;
 }
 async init(){
  try{
   let config:SmtpConfig|undefined;
   if(this.path&&existsSync(this.path)){
    const sealed=readFileSync(this.path,'utf8');
    if(sealed.length>32768||!/^CF_SMTP_V1:[A-Za-z0-9+/]+={0,2}$/.test(sealed))throw Error('Invalid protected SMTP configuration');
    const decoded=await this.vault.decrypt(sealed.slice(11));
    const data=z.object({purpose:z.literal('super-admin-recovery-v1'),config:smtpSchema}).strict().parse(JSON.parse(decoded));
    config=data.config;
   }else if(this.legacyPath){config=smtpSchema.parse(JSON.parse(readFileSync(this.legacyPath,'utf8')))}
   if(config){this.current=this.transport(config);this.state='configured'}
  }catch{this.current=undefined;this.state='storage_error'}
 }
 status(){return {status:this.state,configured:!!this.current,lastAcceptedAt:this.lastAccepted,canConfigure:!!this.path&&!this.configuring}}
 mailer():RecoveryMail|undefined{
  const active=this.current;
  if(!active)return;
  return async(to,subject,text)=>{
   try{
    await active.send(to,subject,text);
    if(this.current===active){this.state='verified';this.lastAccepted=new Date().toISOString()}
   }catch{
    if(this.current===active)this.state='delivery_failed';
    throw Error('Recovery email delivery failed');
   }
  };
 }
 async configure(config:SmtpConfig,to:string,assertAuthorized:()=>void){
  if(!this.path)throw Object.assign(Error('SMTP setup requires a local registry file.'),{statusCode:503});
  if(this.configuring)throw Object.assign(Error('An SMTP test is already running.'),{statusCode:409});
  this.configuring=true;
  let temporary:string|undefined;
  try{
   const candidate=this.transport(smtpSchema.parse(config));
   const plain=JSON.stringify({purpose:'super-admin-recovery-v1',config});
   let sealed:string;
   try{
    sealed=await this.vault.encrypt(plain);
    if(!/^[A-Za-z0-9+/]+={0,2}$/.test(sealed)||sealed.length>32700||Buffer.from(sealed,'base64').toString('utf8')===plain)throw Error('Invalid vault result');
    if(await this.vault.decrypt(sealed)!==plain)throw Error('Vault verification failed');
   }catch{throw Object.assign(Error('Windows protected credential storage is unavailable.'),{statusCode:409})}
   assertAuthorized();
   try{
    await candidate.verify();
    assertAuthorized();
    await candidate.send(to,'ContentFlow Super Admin – email connection test',
     'This message confirms the Super Admin recovery email connection test. No reset link or password was created.');
   }catch(error){
    if((error as {statusCode?:number}).statusCode===403)throw error;
    throw Object.assign(Error('SMTP connection or test email failed. Check server, TLS port, sender authorization and app password.'),{statusCode:409})
   }
   assertAuthorized();
   temporary=this.path+'.'+randomUUID()+'.tmp';
   try{
    writeFileSync(temporary,'CF_SMTP_V1:'+sealed,{flag:'wx',mode:0o600});
    renameSync(temporary,this.path);
   }catch{throw Object.assign(Error('Could not save protected SMTP configuration. Previous configuration was preserved.'),{statusCode:409})}
   temporary=undefined;
   this.current=candidate;this.state='verified';this.lastAccepted=new Date().toISOString();
   return this.status();
  }finally{
   if(temporary&&existsSync(temporary))try{unlinkSync(temporary)}catch{}
   this.configuring=false;
  }
 }
}
