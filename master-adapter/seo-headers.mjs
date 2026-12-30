/**
 * Shared boundary policy for already-provisioned, version-pinned websites.
 * The underlying template snapshot and site databases remain unchanged.
 * Keep public image responses and authored page metadata intact.
 */
const noIndex='noindex, nofollow',privateCache='private, no-store, max-age=0';
const mediaPath=/^\/api\/media\/files\/[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/i;
const privatePrefix=/^\/(?:admin|cf-admin|cf-panel|blog\/preview|uploads\/forms|api\/(?:admin|auth|v1|internal|email|newsletter\/(?:confirm|unsubscribe)))(?:\/|$)/i;
const formUpload=/^\/api\/forms\/[^/]+\/upload(?:\/|$)/i;
const publicSettingNames=new Set([
 'listing_seo:homepage:0','listing_seo:blog:0','schema_config','comments_global_enabled',
 'article_reader','homepage','site_title','site_description','favicon_url','logo_url',
 'dark_favicon_url','dark_logo_url','custom_css','blog_layout','show_sidebar','show_hero',
 'show_editors_pick','custom_head_code','seo_robots_index','robots_txt','design_system',
 'header_config','footer_config','social_links','site_contact','default_theme','contact_form_id',
]);
function paths(url){
 const raw=String(url??'').split(/[?#]/,1)[0],found=[raw];let decoded=raw;
 for(let i=0;i<2;i++){try{const next=decodeURIComponent(decoded);if(next===decoded)break;found.push(next);decoded=next;}catch{break;}}
 return found.map(path=>path.replace(/\\/g,'/').replace(/\/+/g,'/'));
}
export const isPrivateManagedPath=url=>paths(url).some(path=>privatePrefix.test(path)||formUpload.test(path));
const isApi=url=>paths(url).some(path=>/^\/api(?:\/|$)/i.test(path));
function cloudinaryImage(location){
 try{
  const url=new URL(location);
  return url.protocol==='https:'&&url.host==='res.cloudinary.com'&&!url.username&&!url.password&&!url.search&&!url.hash&&
   /^\/[A-Za-z0-9_-]+\/image\/upload\/v[0-9]+\/[A-Za-z0-9_/-]+\.[A-Za-z0-9]{1,12}$/.test(url.pathname);
 }catch{return false;}
}
function isPublicMedia(facts){
 if(!['GET','HEAD'].includes(facts.method)||!mediaPath.test(paths(facts.url)[0]??'')||facts.status>=400)return false;
 let download=false;try{download=new URL(facts.url,'http://fixture.invalid').searchParams.get('download')==='1';}catch{return false;}
 if(download||!/^public(?:,|$)/i.test(facts.cacheControl??'')||/^attachment/i.test(facts.disposition??''))return false;
 if([200,206,304].includes(facts.status))return /^image\/[a-z0-9.+-]+(?:;|$)/i.test(facts.contentType??'');
 return facts.status===302&&cloudinaryImage(facts.location??'');
}
export function managedResponsePolicy(facts){
 const privateRoute=isPrivateManagedPath(facts.url),apiRoute=isApi(facts.url);
 return {noIndex:privateRoute||facts.status>=400||(apiRoute&&!isPublicMedia(facts)),privateCache:privateRoute};
}
function object(value){return value&&typeof value==='object'&&!Array.isArray(value);}
function safeSlug(slug){
 if(typeof slug!=='string'||!slug||slug.length>255)return null;
 let decoded=slug;
 for(let i=0;i<2;i++){try{const next=decodeURIComponent(decoded);if(next===decoded)break;decoded=next;}catch{return null;}}
 return !decoded||decoded==='.'||decoded==='..'||/[\\/?#\u0000-\u001f\u007f]/.test(decoded)?null:decoded;
}
const emptySitemap=()=>({allowIndex:false,homepage:false,blog:false,posts:[],pages:[],categories:[],tags:[],authors:[]});
export function filterManagedPublicPayload(url,payload){
 const path=paths(url)[0];
 if(path==='/api/settings/public'){
  // The existing API sends an object. Filter its keys before serialization, without
  // reading, parsing, logging or copying the values of nonpublic settings.
  const settings=object(payload)&&object(payload.settings)?payload.settings:null;
  if(!settings)return {settings:{seo_robots_index:false}};
  const safe={};
  for(const key of publicSettingNames)if(Object.hasOwn(settings,key))safe[key]=settings[key];
  if(Object.hasOwn(safe,'seo_robots_index')&&typeof safe.seo_robots_index!=='boolean')safe.seo_robots_index=false;
  return {settings:safe};
 }
 if(path==='/api/public/sitemap-data'){
  if(!object(payload)||payload.allowIndex!==true)return emptySitemap();
  const eligible=(entry,prefix)=>{
   const slug=object(entry)?safeSlug(entry.slug):null;
   return slug!==null&&!isPrivateManagedPath(prefix+slug)&&!isApi(prefix+slug);
  };
  const list=(name,prefix)=>Array.isArray(payload[name])?payload[name].filter(entry=>eligible(entry,prefix)):[];
  return {...payload,posts:list('posts','/blog/'),pages:list('pages','/'),categories:list('categories','/category/'),tags:list('tags','/tag/'),
   authors:Array.isArray(payload.authors)?payload.authors.filter(entry=>object(entry)&&/^[1-9]\d{0,9}$/.test(String(entry.id))):[]};
 }
 return payload;
}
export function registerManagedApiSeo(app,pool){
 app.addHook('preSerialization',async(req,reply,payload)=>{
  if(reply.statusCode!==200)return payload;
  return filterManagedPublicPayload(req.url,payload);
 });
 // Older snapshots allowed a profile for any active account. Match the public
 // author-avatar and sitemap publication requirement, using this site's own pool.
 app.addHook('preHandler',async(req,reply)=>{
  if(reply.sent||req.routeOptions.url!=='/api/authors/:id'||!['GET','HEAD'].includes(req.method))return;
  const id=String(req.params?.id??'');
  if(!/^[1-9]\d{0,9}$/.test(id)||Number(id)>2147483647)return reply.code(404).send({error:'Author not found'});
  const result=await pool.query("SELECT 1 FROM users u WHERE u.id=$1 AND u.status='active' AND EXISTS(SELECT 1 FROM posts p WHERE p.author_id=u.id AND p.status='published') LIMIT 1",[id]);
  if(!result.rows.length)return reply.code(404).send({error:'Author not found'});
 });
 app.addHook('onSend',async(req,reply,payload)=>{
  const policy=managedResponsePolicy({url:req.url,method:req.method,status:reply.statusCode,
   contentType:String(reply.getHeader('content-type')??''),cacheControl:String(reply.getHeader('cache-control')??''),
   disposition:String(reply.getHeader('content-disposition')??''),location:String(reply.getHeader('location')??'')});
  if(policy.noIndex)reply.header('X-Robots-Tag',noIndex);
  if(policy.privateCache)reply.header('Cache-Control',privateCache);
  return payload;
 });
}

function getPassedHeader(headers,name){
 if(Array.isArray(headers)){
  for(let i=headers.length-2;i>=0;i-=2)if(String(headers[i]).toLowerCase()===name)return String(headers[i+1]??'');
 }else if(headers&&typeof headers==='object'){
  for(const key of Object.keys(headers))if(key.toLowerCase()===name)return String(headers[key]??'');
 }
}
function withoutHeaders(headers,remove){
 if(Array.isArray(headers)){
  const answer=[];for(let i=0;i<headers.length;i+=2)if(!remove.has(String(headers[i]).toLowerCase()))answer.push(headers[i],headers[i+1]);return answer;
 }
 if(headers&&typeof headers==='object')return Object.fromEntries(Object.entries(headers).filter(([key])=>!remove.has(key.toLowerCase())));
 return headers;
}
/** Set final headers (including streaming or redirect responses) without rewriting bodies. */
export function installManagedWebSeo(req,res){
 const original=res.writeHead;
 res.writeHead=function(status,...rest){
  const headerIndex=typeof rest[0]==='string'?1:0,passed=rest[headerIndex];
  const header=name=>getPassedHeader(passed,name)??String(this.getHeader(name)??'');
  const p=managedResponsePolicy({url:req.url,method:req.method,status,
   contentType:header('content-type'),cacheControl:header('cache-control'),disposition:header('content-disposition'),location:header('location')});
  const remove=new Set();
  if(p.noIndex){this.setHeader('X-Robots-Tag',noIndex);remove.add('x-robots-tag');}
  if(p.privateCache){this.setHeader('Cache-Control',privateCache);remove.add('cache-control');}
  if(remove.size&&passed!==undefined)rest[headerIndex]=withoutHeaders(passed,remove);
  return original.call(this,status,...rest);
 };
}
export function rejectManagedWebResponse(res){
 res.setHeader('X-Robots-Tag',noIndex);res.setHeader('Cache-Control',privateCache);
}
/** Only override known default/disabled-index documents. Custom enabled robots rules
 * are delegated verbatim to the existing pinned Next handler, not rewritten. */
export function knownPolicyDocument(path,settings,origin){
 if(!object(settings)||typeof settings.allowIndex!=='boolean')return null;
 if(path==='/sitemap-index.xml'&&settings.allowIndex===false)return {type:'application/xml; charset=utf-8',body:'<?xml version="1.0" encoding="UTF-8"?>\n<sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"></sitemapindex>\n'};
 if(path!=='/robots.txt'||typeof settings.content!=='string')return null;
 if(settings.allowIndex&&settings.content.split(/\r?\n/).some(line=>line.trim()&&!line.trim().startsWith('#')))return null;
 // Leave admin paths crawlable so Google can observe their noindex response; neither
 // this directive nor any robots rule grants access to protected data.
 const lines=['User-agent: *','Allow: /','Disallow: /api$','Disallow: /api/','Disallow: /uploads/forms/'];
 if(settings.allowIndex)lines.push('Sitemap: '+new URL('/sitemap.xml',origin).href);
 return {type:'text/plain; charset=utf-8',body:lines.join('\n')+'\n'};
}
export async function serveKnownPolicyDocument(req,res,site,fetcher=fetch){
 const path=(req.url??'').split('?',1)[0];
 if(!['GET','HEAD'].includes(req.method)||!['/robots.txt','/sitemap-index.xml'].includes(path))return false;
 let document;
 try{
  const response=await fetcher('http://127.0.0.1:'+site.api+'/api/public/robots',{method:'GET',cache:'no-store',redirect:'error',signal:AbortSignal.timeout(2000)});
  if(!response.ok)return false;
  const text=await response.text();if(text.length>30000)return false;
  document=knownPolicyDocument(path,JSON.parse(text),site.origin);
 }catch{return false;}
 if(!document)return false;
 res.setHeader('Content-Type',document.type);res.setHeader('Cache-Control','no-store');res.setHeader('Content-Length',Buffer.byteLength(document.body));
 res.writeHead(200).end(req.method==='HEAD'?undefined:document.body);return true;
}
