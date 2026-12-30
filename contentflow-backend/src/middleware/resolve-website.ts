import type {Registry} from '../database/connection.js';
import {demoKeySchema} from '../types/website.js';
export const httpError=(statusCode:number,message:string)=>Object.assign(new Error(message),{statusCode});
export function resolveWebsite(r:Registry,slug:string,includeInactive=false){
 const key=demoKeySchema.safeParse(slug);if(!key.success)throw httpError(404,'Demo website not found');
 const website=r.one("SELECT w.id,w.slug,w.status,w.name,a.email AS owner_email,a.id AS owner_id,a.status AS owner_status,d.fixture_key FROM demo_sites d JOIN websites w ON w.id=d.website_id JOIN accounts a ON a.id=w.owner_id WHERE w.slug=? AND d.fixture_key=?",slug,key.data);
 if(!website||(!includeInactive&&(website.status==='inactive'||website.status==='failed')))throw httpError(404,'Demo website not available');
 return {website,key:key.data};
}
