import { z } from 'zod';
import { resolve,join,dirname } from 'node:path';
import {existsSync} from 'node:fs';
const schema=z.object({
 SUPER_ADMIN_DB_PATH:z.string().min(1).default('../.local/platform-registry.sqlite'),
 SUPER_ADMIN_ORIGIN:z.url().default('http://127.0.0.1:3002'),
 SUPER_ADMIN_PORT:z.coerce.number().int().min(1024).max(65535).default(4002),
 SUPER_ADMIN_HOST:z.enum(['127.0.0.1','localhost','::1']).default('127.0.0.1'),
 CF_DEMO_PG_CONFIG:z.string().min(1).optional(),
 CF_DEMO_PG_ADMIN:z.string().min(1).optional(),
 CF_MASTER_ROOT:z.string().min(1).optional(),
 SUPER_ADMIN_SMTP_CONFIG:z.string().min(1).optional(),
 CF_LOCAL_STAGING_DOMAIN:z.literal('localhost').default('localhost'),
 SUPER_ADMIN_SESSION_MINUTES:z.coerce.number().int().min(1).max(1440).default(480)
});
export function config(){
 const e=schema.parse(process.env);const origin=new URL(e.SUPER_ADMIN_ORIGIN);
 if(origin.origin!==e.SUPER_ADMIN_ORIGIN)throw new Error('Origin must be exact and have no path.');
 if(process.env.NODE_ENV==='production' && origin.protocol!=='https:')throw new Error('Production requires HTTPS origin.');
 const path=resolve(e.SUPER_ADMIN_DB_PATH);
 if(/contentflow[\\/](blog-cms|\.local)/i.test(path))throw new Error('Registry must be isolated from CMS.');
 const pg=join(dirname(path),'registry-postgres');
 const registryPgFolder=existsSync(join(pg,'active'))?pg:undefined;
 return {path,registryPgFolder,demoPgConfig:e.CF_DEMO_PG_CONFIG,pgAdminPath:e.CF_DEMO_PG_ADMIN,masterRoot:e.CF_MASTER_ROOT?resolve(e.CF_MASTER_ROOT):undefined,origin:origin.origin,secure:origin.protocol==='https:',port:e.SUPER_ADMIN_PORT,host:e.SUPER_ADMIN_HOST,sessionMinutes:e.SUPER_ADMIN_SESSION_MINUTES,localStagingDomain:e.CF_LOCAL_STAGING_DOMAIN,recoveryMailPath:e.SUPER_ADMIN_SMTP_CONFIG};
}
export type Config=ReturnType<typeof config>;
