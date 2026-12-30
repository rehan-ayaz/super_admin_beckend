import { readFileSync, writeFileSync, existsSync, mkdirSync } from 'node:fs';
import { createHash, randomBytes } from 'node:crypto';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { siteById, credentials, environment, verifyDomain, domainName, sites, directory } from './registry.mjs';
import { registerManagedApiSeo } from './seo-headers.mjs';
import { readAdministratorCredential, seedAdministrator, verifyAdministratorSeed } from './administrator-credential.mjs';

const site = siteById(process.env.CONTENTFLOW_MASTER_SITE);
const keys = credentials(site);
const api = join(site.dir,'api');
const expected = environment(site,'api');
if (process.cwd() !== api || existsSync(join(api,'.env')) ||
    Object.entries(expected).some(([k,v]) => process.env[k] !== v)) throw Error('Unexpected worker config');
const source = name => import(pathToFileURL(join(api,'src',name+'.ts')).href);
const { pool } = await source('db/pool');
const binding = createHash('sha256').update(keys.identity).digest('hex');
const action = process.argv[2];
const administratorCredential = action === 'provision' && site.administratorUsername ? await readAdministratorCredential(process.stdin,site.administratorUsername) : null;
const client = await pool.connect();
try {
  const { rows:[database] } = await client.query('SELECT current_database() AS name, current_user AS role, inet_server_port() AS port');
  if (database.name !== site.database || database.role !== site.id || database.port !== site.pg) throw Error('Database mismatch');
  const { rows:[state] } = await client.query("SELECT to_regclass('public.master_site') AS identity, to_regclass('public.users') AS users");
  if (!state.identity && action !== 'provision') throw Error('Unmanaged database');
  if (!state.identity && state.users) {
    const prior = await client.query("SELECT 1 FROM users UNION ALL SELECT 1 FROM posts UNION ALL SELECT 1 FROM pages LIMIT 1");
    if (prior.rowCount) throw Error('Unmanaged database');
  }
  if (state.identity) {
    const { rows:[record] } = await client.query('SELECT * FROM master_site');
    if (record?.site_id !== site.id || record.primary_origin !== site.origin ||
        record.binding_hash !== binding || record.version !== 1) throw Error('Site binding mismatch');
  }
  if (action === 'provision') {
    const { runMigrations } = await source('db/migrate');
    await runMigrations();
    await client.query('BEGIN');
    await client.query('SELECT pg_advisory_xact_lock(641082473)');
    await client.query(readFileSync(new URL('./001_identity.sql',import.meta.url),'utf8'));
    const added = await client.query('INSERT INTO master_site(site_id,primary_origin,binding_hash) VALUES($1,$2,$3) ON CONFLICT DO NOTHING',[site.id,site.origin,binding]);
    if (added.rowCount) await seed();
    else if (administratorCredential) await verifyAdministratorSeed(client,site,administratorCredential);
    await client.query('COMMIT');
    const { rows:[result] } = await client.query('SELECT count(*) AS migrations FROM schema_migrations');
    console.log(site.id, result.migrations, 'migrations');
  } else if (action === 'challenge' || action === 'verify') {
    const host = domainName(process.argv[3]);
    if (sites.some(s => new URL(s.origin).hostname === host)) throw Error('Reserved name');
    const claims = join(directory,'claims');
    const claim = join(claims,host);
    mkdirSync(claims,{recursive:true});
    if (action === 'challenge') {
      if (!existsSync(claim)) writeFileSync(claim,site.id,{flag:'wx'});
      if (readFileSync(claim,'utf8') !== site.id) throw Error('Domain claimed by another website');
      const token = randomBytes(32).toString('hex');
      const result = await client.query('INSERT INTO master_domains(hostname,challenge) VALUES($1,$2) ON CONFLICT(hostname) DO UPDATE SET challenge=excluded.challenge WHERE master_domains.verified_at IS NULL',[host,token]);
      if (!result.rowCount) throw Error('Already verified');
      console.log('_contentflow.'+host, 'contentflow='+token);
    } else {
      if (readFileSync(claim,'utf8') !== site.id) throw Error('Wrong site');
      const { rows:[entry] } = await client.query('SELECT challenge FROM master_domains WHERE hostname=$1',[host]);
      if (!entry || !await verifyDomain(host,entry.challenge)) throw Error('Domain verification failed');
    const verified = await client.query('UPDATE master_domains SET verified_at=now() WHERE hostname=$1 AND challenge=$2',[host,entry.challenge]);
    if (!verified.rowCount) throw Error('Domain challenge changed');
    }
  } else if (!action) {
    const { rows } = await client.query('SELECT hostname FROM master_domains WHERE verified_at IS NOT NULL');
    const aliases = rows.map(row=>domainName(row.hostname));
    if (aliases.some(host=>readFileSync(join(directory,'claims',host),'utf8') !== site.id)) throw Error('Invalid domain claim');
    writeFileSync(join(site.dir,'domains.json'),JSON.stringify(aliases));
  } else throw Error('Unknown worker action');
} catch (error) {
  await client.query('ROLLBACK');
  throw Error('Site initialization failed: ' + (error.code || (administratorCredential ? 'Administrator schema validation failed' : error.message)));
} finally {
  client.release();
  if (action) await pool.end();
}

async function seed() {
  const { hashPasswordAsync } = await source('utils/crypto');
  const { designSystemSchema, defaultDesignSystem } = await source('design-system');
  const { headerConfigSchema, footerConfigSchema, siteContactSchema } = await source('site-config');
  const { schemaSettingsInput } = await source('seo-schema');
  const { homepageSchema } = await source('homepage');
  const { name, color, topic, title, email } = site;
  const description = site.demo ? name + ' is a sample independent magazine exploring creativity, everyday living, community and practical digital skills. All demo stories and profiles are fictional.' : name + ' editorial notes on ' + topic.toLowerCase() + '.';
  const logo = {logo_url:'/brand.svg',logo_alt:name};
  const menu_items = ['Home','Blog','About','Contact'].map(label => ({
    label, id:label.toLowerCase(), href:label === 'Home' ? '/' : '/'+label.toLowerCase()
  }));
  const settings = {
    site_title:name, site_description:description, logo_url:logo.logo_url, favicon_url:'/mark.svg',
    homepage:homepageSchema.parse({seo:{title:name,description,blogDescription:description,socialImage:'/cover.png'}}),
    social_links:[], seo_robots_index:false,
    design_system:designSystemSchema.parse({...defaultDesignSystem,site:{...defaultDesignSystem.site,primary:color}}),
    site_contact:siteContactSchema.parse({email:site.demo?'editorial@example.test':email,phone:site.demo?'+1 202-555-0147':'',location:site.demo?'Riverside Studio (Demo)':'',about_widget_text:description}),
    header_config:headerConfigSchema.parse({...logo, menu_items}),
    footer_config:footerConfigSchema.parse({...logo,description,show_instagram:false,instagram_label:'',
      cta_title:'Stay updated with '+name,copyright_text:'© '+name,columns:[{id:'pages',title:'Pages',links:menu_items}]}),
    schema_config:schemaSettingsInput.parse({website_name:name,org_name:name,org_logo:site.origin+logo.logo_url,person_name:name+' Editorial'})
  };
  for (const [key,value] of Object.entries(settings)) {
    await client.query('INSERT INTO settings(key,value) VALUES($1,$2::jsonb) ON CONFLICT(key) DO UPDATE SET value=excluded.value',[key,JSON.stringify(value)]);
  }
  const owner = await seedAdministrator(client,site,administratorCredential,()=>hashPasswordAsync(keys.password));
  if (!site.demo) return;
  await client.query("INSERT INTO users(name,email,password_hash,role,status) VALUES($1,$2,$3,'editor','active')",[name+' Editor','editor@'+site.id+'.example',await hashPasswordAsync(keys.editor)]);
  const {rows:[category]} = await client.query('INSERT INTO categories(name,slug) VALUES($1,$2) RETURNING id',[topic,topic.toLowerCase()]);
  for (const slug of ['welcome',site.id+'-notes']) {
    await client.query("INSERT INTO posts(title,slug,excerpt,content_html,featured_image,category_id,author_id,status,is_featured,published_at) VALUES($1,$2,$3,$4,$5,$6,$7,'published',true,now())",
      [slug === 'welcome' ? title : topic+' notes',slug,description,'<p>'+description+'</p>','/cover.png',category.id,owner.id]);
  }
  await client.query("INSERT INTO pages(title,slug,content_html,status) VALUES($1,'about',$2,'published')",['About '+name,'<p>'+description+'</p>']);
  await client.query("INSERT INTO media(name,type,folder,url,alt_text) VALUES($1,'image','Brand','/cover.png',$2)",[site.id+'-cover.png',name]);
  // Optional, version-pinned synthetic fixture; never applied to existing sites.
  const demoFixture = join(api,'src','db','demo-content.sql');
  if (existsSync(demoFixture)) {
    await client.query("SET LOCAL contentflow.demo_seed = 'on'");
    await client.query(readFileSync(demoFixture,'utf8'));
    await client.query("SET LOCAL contentflow.demo_seed = 'off'");
  }
}

if (!action) {
  const { buildApp } = await source('app');
  const app = await buildApp();
  registerManagedApiSeo(app,pool);
  app.addHook('onRequest',async (req,reply) => {
    if (req.headers.host !== '127.0.0.1:'+site.api ||
        (req.headers.origin && req.headers.origin !== site.origin)) return reply.header('X-Robots-Tag','noindex, nofollow').header('Cache-Control','private, no-store').code(421).send({error:'Invalid site'});
  });
  await app.listen({host:'127.0.0.1',port:site.api});
}
