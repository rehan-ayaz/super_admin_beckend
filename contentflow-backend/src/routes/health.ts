import type {FastifyInstance} from 'fastify';import type {Registry} from '../database/connection.js';
export function registerHealth(app:FastifyInstance,r:Registry){
 app.get('/api/health',async()=>({status:'ok',registry:!!r.one('SELECT 1 AS ok'),...(r.postgres?{provider:'postgresql'}:{})}));
}
