import { randomBytes } from 'node:crypto';
import { resolveTxt } from 'node:dns/promises';
import { readFileSync, writeFileSync, mkdirSync, existsSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { isIP } from 'node:net';
import { validAdministratorUsername } from './administrator-credential.mjs';

export const adapter = fileURLToPath(new URL('./', import.meta.url));
export const root = resolve(process.env.CF_MASTER_ROOT || 'D:/Addiztech/contentflow');
export const directory = resolve(adapter, '../.local/provisioned-sites');
const manifestPath = process.env.CF_MASTER_MANIFEST;
if (!manifestPath || !resolve(manifestPath).startsWith(directory + (process.platform === 'win32' ? '\\' : '/'))) throw Error('Missing managed site manifest');
const managed = JSON.parse(readFileSync(manifestPath, 'utf8'));
export const sites = [managed];
const distinct = values => new Set(values).size === values.length;
const hosts = sites.map(s => new URL(s.origin).hostname);
const ports = sites.flatMap(s => [Number(new URL(s.origin).port), s.api, s.pg, s.redis]);
if (!distinct(hosts) || !distinct(ports) || !distinct(sites.map(s => s.id)) ||
    !ports.every(p => Number.isInteger(p) && p > 1024 && p < 65536)) throw Error('Duplicate or invalid endpoints');
for (const site of sites) {
  const url = new URL(site.origin);
  const loopback = ['127.0.0.1','localhost'].includes(url.hostname) ||
    /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.localhost$/.test(url.hostname);
  if (!loopback || url.protocol !== 'http:' ||
      url.origin !== site.origin || !/^[a-z][a-z0-9_]{1,30}$/.test(site.id) ||
      !/^[\p{L}\p{N}][\p{L}\p{M}\p{N} .,&'!()_+-]{0,59}$/u.test(site.name) || site.name !== site.name.trim() || !/^#[a-f0-9]{6}$/i.test(site.color)) {
    throw Error('Invalid local registry entry');
  }
  site.dir = join(directory, site.id);
  site.database = 'cf_' + site.id;
  if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(site.email) || typeof site.demo !== 'boolean' || resolve(manifestPath)!==join(site.dir,'manifest.json')) throw Error('Invalid managed site manifest');
  if (site.administratorUsername !== undefined && !validAdministratorUsername(site.administratorUsername)) throw Error('Invalid managed administrator username');
  Object.freeze(site);
}

export function siteById(id) {
  const site = sites.find(s => s.id === id);
  if (!site) throw Error('Unknown site');
  return site;
}

const key = () => randomBytes(32).toString('hex');
const secretNames = ['JWT_ACCESS_SECRET','JWT_REFRESH_SECRET','COOKIE_SECRET',
  'ENCRYPTION_KEY','TOKEN_ENCRYPTION_KEY','SESSION_SECRET','REVALIDATE_SECRET',
  'postgres','bootstrap','redis','password','editor','identity'];
export function credentials(site, create = false) {
  const path = join(site.dir, 'credentials.json');
  const expectedNames = site.administratorUsername ? secretNames.filter(name=>name!=='password') : secretNames;
  if (create && !existsSync(path)) {
    mkdirSync(site.dir, { recursive: true });
    const values = Object.fromEntries(expectedNames.map(name => [name,key()]));
    writeFileSync(path, JSON.stringify(values), { flag: 'wx', mode: 0o600 });
  }
  const privateValues = JSON.parse(readFileSync(path, 'utf8'));
  if (Object.keys(privateValues).length !== expectedNames.length ||
      !expectedNames.every(name => /^[a-f0-9]{64}$/.test(privateValues[name])) ||
      !distinct(Object.values(privateValues))) throw Error('Invalid site secrets');
  return privateValues;
}

export function environment(site, service) {
  const keys = credentials(site);
  for (const other of sites) {
    if (other !== site && existsSync(join(other.dir,'credentials.json')) &&
        Object.values(credentials(other)).some(v=>Object.values(keys).includes(v))) {
      throw Error('Shared site credentials');
    }
  }
  const internal = 'http://127.0.0.1:' + site.api;
  const env = {};
  for (const name of ['Path','SystemRoot','WINDIR','TEMP','TMP','USERPROFILE','APPDATA','LOCALAPPDATA','ComSpec','PATHEXT','CF_MASTER_ROOT','CF_MASTER_MANIFEST']) {
    if (process.env[name]) env[name] = process.env[name];
  }
  Object.assign(env, { CONTENTFLOW_MASTER_SITE: site.id, NEXT_PUBLIC_SITE_URL: site.origin,
    REVALIDATE_SECRET: keys.REVALIDATE_SECRET, NEXT_TELEMETRY_DISABLED: '1' });
  if (service === 'web') return { ...env, NODE_ENV: 'production', NEXT_PUBLIC_API_URL: site.origin,
    API_INTERNAL_URL: internal, CONTENTFLOW_API_FORWARD_URL: internal, NODE_OPTIONS: '--max-old-space-size=2048' };
  return { ...env, NODE_ENV: 'development', PORT: String(site.api), CORS_ORIGINS: site.origin,
    ALLOW_PUBLIC_SIGNUP: 'false', CONTENTFLOW_DB_POOL_MAX: '4', DATABASE_URL: 'postgresql://' + site.id + ':' + keys.postgres +
      '@127.0.0.1:' + site.pg + '/' + site.database,
    REDIS_URL: 'redis://:' + keys.redis + '@127.0.0.1:' + site.redis,
    ...Object.fromEntries(Object.entries(keys).filter(([k]) => /^[A-Z_]+$/.test(k))) };
}

export function domainName(value) {
  if (typeof value !== 'string' || value.length > 253 || isIP(value) ||
      !/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(value)) {
    throw Error('Expected a lowercase DNS name');
  }
  return value;
}

export async function verifyDomain(host, challenge, lookup = resolveTxt) {
  const domain = domainName(host);
  if (!/^[a-f0-9]{64}$/.test(challenge)) throw Error('Invalid challenge');
  const records = await lookup('_contentflow.' + domain);
  return records.some(parts => parts.join('') === 'contentflow=' + challenge);
}

export function authorize(request, site, aliases = []) {
  const host = request.headers.host;
  if (request.headersDistinct.host?.length !== 1 || !request.url.startsWith('/') ||
      request.url.startsWith('//') || request.url.includes('\\')) return 421;
  if (host !== new URL(site.origin).host) {
    return aliases.includes(host) && ['GET','HEAD'].includes(request.method) ? 308 : 421;
  }
  if (request.headers.origin && request.headers.origin !== site.origin) return 403;
  for (const header of Object.keys(request.headers)) {
    if (header === 'forwarded' || header.startsWith('x-forwarded-') || header.startsWith('x-middleware-') ||
        ['x-site-id','x-website-id','x-original-url','x-rewrite-url','x-real-ip'].includes(header)) {
      delete request.headers[header];
    }
  }
  return 200;
}
