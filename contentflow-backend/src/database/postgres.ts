
const adminSchema=z.object({
 host:z.literal('127.0.0.1'),port:z.literal(55433),database:z.literal('postgres'),
 user:z.literal('cf_demo_admin'),password:z.string().regex(/^[A-Za-z0-9_-]{32,}$/)
}).strict();
export function loadPgAdmin(path:string){
 return adminSchema.parse(JSON.parse(readFileSync(path,'utf8')));
}
import pg from 'pg';import {z} from 'zod';import {readFileSync} from 'node:fs';import {demoKeySchema,type DemoKey} from '../types/website.js';
const site=z.object({database:z.string(),user:z.string(),password:z.string().min(32)}).strict();
const schema=z.object({host:z.literal('127.0.0.1'),port:z.literal(55433),sites:z.object({'example-blog':site,'tech-journal':site}).strict()}).strict();
export type DemoPgConfig=z.infer<typeof schema>;
export const identities:Record<DemoKey,{database:string;user:string}>={'example-blog':{database:'contentflow_demo_a',user:'cf_demo_a_reader'},'tech-journal':{database:'contentflow_demo_b',user:'cf_demo_b_reader'}};
export function loadPgConfig(path:string):DemoPgConfig{
 const value=schema.parse(JSON.parse(readFileSync(path,'utf8')));
 for(const key of demoKeySchema.options){const x=value.sites[key],expected=identities[key];if(x.database!==expected.database||x.user!==expected.user)throw Error('Unexpected demo database identity');}
 return value;
}
export function pgPool(config:DemoPgConfig,key:DemoKey){const x=config.sites[key];const pool=new pg.Pool({host:config.host,port:config.port,...x,max:2,connectionTimeoutMillis:3000,idleTimeoutMillis:10000,statement_timeout:4000,application_name:'contentflow-demo-read'});pool.on('error',()=>{});return pool}
