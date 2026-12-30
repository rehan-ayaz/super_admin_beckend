import type {FastifyInstance} from 'fastify';import type {Registry} from '../database/connection.js';import {digest} from '../security/crypto.js';import type {RateLimit} from '../security/permissions.js';import {resolveDemo} from '../modules/websites/demo-fixtures.js';import type {PgWebsiteRepository} from '../modules/websites/website.repository.js';
export function registerPosts(app:FastifyInstance,r:Registry,c:{path:string},limit:RateLimit,pgDemo:PgWebsiteRepository|null){
 app.get('/api/demo/:slug',async(req)=>{limit('demo-read:'+digest(req.ip),240,60000);const slug=(req.params as {slug:string}).slug;return pgDemo?await pgDemo.resolve(slug):resolveDemo(r,c.path,slug);});
}
