import assert from 'node:assert/strict';
import test from 'node:test';
import { Readable } from 'node:stream';
import { readAdministratorCredential, seedAdministrator, verifyAdministratorSeed, validAdministratorUsername } from './administrator-credential.mjs';

const credential = {administratorUsername:'tenant.admin',administratorPasswordHash:'scrypt-v2:'+ 'a'.repeat(32)+':'+ 'b'.repeat(128)};
const site = {name:'Synthetic tenant',email:'OWNER@example.test',administratorUsername:'tenant.admin'};
const stream = data=>Readable.from([Buffer.from(data)]);

test('bounded hash-only private input strictly binds normalized username and suppresses malformed input',async()=>{
  assert.deepEqual(await readAdministratorCredential(stream(JSON.stringify(credential)),site.administratorUsername),credential);
  assert.equal(validAdministratorUsername('TENANT.ADMIN'),false);
  assert.equal(validAdministratorUsername('tenant@example.test'),false);
  for(const invalid of [
    JSON.stringify({...credential,administratorUsername:'peer.admin'}),
    JSON.stringify({...credential,password:'synthetic-secret'}),
    JSON.stringify({...credential,administratorPasswordHash:'plaintext-secret'}),
    'password-secret malformed', 'x'.repeat(1025),
  ]) await assert.rejects(readAdministratorCredential(stream(invalid),site.administratorUsername),{message:'Invalid administrator credential input'});
});
test('seed uses supplied hash directly, retries verify exact existing active admin, no overwrite',async()=>{
  const queries=[];
  let matches=true;
  const client={query:async(sql,params)=>{
    queries.push({sql,params});
    if(sql.startsWith('INSERT'))return {rows:[{id:1}]};
    return {rowCount:matches?1:0};
  }};
  assert.deepEqual(await seedAdministrator(client,site,credential,()=>{throw Error('legacy generation was called')}),{id:1});
  assert.match(queries[0].sql,/username,password_hash,role,status/);
  assert.deepEqual(queries[0].params,[site.name+' Owner','owner@example.test',credential.administratorUsername,credential.administratorPasswordHash]);
  await verifyAdministratorSeed(client,site,credential);
  matches=false;
  await assert.rejects(verifyAdministratorSeed(client,site,credential),/refusing overwrite/);
  assert.equal(queries.filter(q=>!/^(INSERT|SELECT)/.test(q.sql)).length,0);
});
test('legacy manifest still seeds generated hash with email-only identity',async()=>{
  const legacy={name:'Synthetic legacy',email:'legacy@example.test'};
  let called=0;
  await seedAdministrator({query:async(sql,params)=>{
    assert.doesNotMatch(sql,/username/);
    assert.deepEqual(params,['Synthetic legacy Owner',legacy.email,'synthetic-generated-hash']);
    return {rows:[{id:2}]};
  }},legacy,null,async()=>{called++;return 'synthetic-generated-hash'});
  assert.equal(called,1);
});