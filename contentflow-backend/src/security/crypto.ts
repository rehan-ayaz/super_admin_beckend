import { randomBytes, createHash, createHmac, scrypt, timingSafeEqual } from 'node:crypto';
const opts={N:32768,r:8,p:3,maxmem:64*1024*1024};
export const token=()=>randomBytes(32).toString('base64url');
export const digest=(s:string)=>createHash('sha256').update(s).digest('hex');
let active=0;
async function derive(p:string,s:string){if(active>=4)throw Object.assign(new Error('Authentication busy'),{statusCode:503});active++;try{return await new Promise<Buffer>((res,rej)=>scrypt(p,s,64,opts,(err,b)=>err?rej(err):res(b)));}finally{active--;}}
export async function hashPassword(p:string){const salt=randomBytes(16).toString('hex');return 'scrypt-v1:'+salt+':'+(await derive(p,salt)).toString('hex');}
export async function verifyPassword(p:string,stored:string|null){const valid=stored?.match(/^scrypt-v1:([a-f0-9]{32}):([a-f0-9]{128})$/);const actual=await derive(p,valid?.[1]??'0'.repeat(32));const expected=Buffer.from(valid?.[2]??'0'.repeat(128),'hex');return timingSafeEqual(actual,expected)&&!!valid;}
export function safeEqual(a:string,b:string){const x=Buffer.from(a), y=Buffer.from(b);return x.length===y.length&&timingSafeEqual(x,y);}

// Stable, domain-separated token for this session. It cannot reveal the session token.
export const sessionCsrf=(sessionToken:string)=>createHmac('sha256',sessionToken).update('contentflow-super-admin/csrf/v1').digest('base64url');

// The tenant CMS verifies scrypt-v2 with the same bounded current KDF profile.
// Submitted credentials are hashed before any durable registry/job data is written.
export async function hashMasterPassword(p:string){const salt=randomBytes(16).toString('hex');return 'scrypt-v2:'+salt+':'+(await derive(p,salt)).toString('hex');}
export async function verifyMasterPassword(p:string,stored:string|null){const valid=stored?.match(/^scrypt-v2:([a-f0-9]{32}):([a-f0-9]{128})$/);const actual=await derive(p,valid?.[1]??'0'.repeat(32));const expected=Buffer.from(valid?.[2]??'0'.repeat(128),'hex');return timingSafeEqual(actual,expected)&&!!valid;}