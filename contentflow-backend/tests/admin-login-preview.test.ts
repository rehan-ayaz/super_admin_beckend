import {test} from 'node:test';
import assert from 'node:assert/strict';
import {verifyAdminLoginPage} from '../src/modules/websites/master-provisioner.js';

const origin='http://fixture-site.localhost:19000';
const protectedRobots='noindex, nofollow, noarchive';
test('existing direct login and new same-origin redirect to protected cf-panel are verified by actual GET',async()=>{
 const direct:string[]=[];
 assert.equal(await verifyAdminLoginPage(origin,async path=>{direct.push(path);return {status:200}}),true);
 assert.deepEqual(direct,['/admin/login']);
 for(const location of ['/cf-panel',origin+'/cf-panel']){
  const paths:string[]=[];
  const valid=await verifyAdminLoginPage(origin,async path=>{paths.push(path);return path==='/admin/login'?{status:307,location}:{status:200,robotsTag:protectedRobots}});
  assert.equal(valid,true);assert.deepEqual(paths,['/admin/login','/cf-panel']);
 }
});
test('external, different port, credentials, protocol-relative, unsafe path or redirect loop never trigger a second fetch',async()=>{
 for(const location of ['http://other.localhost:19000/cf-panel','http://fixture-site.localhost:19001/cf-panel','https://fixture-site.localhost:19000/cf-panel','http://attacker@fixture-site.localhost:19000/cf-panel','//fixture-site.localhost:19000/cf-panel','/','/api/health','/admin/login','/cf-panel?next=https://other.test','/cf-panel#hidden','/\\cf-panel','/cf-panel%2f','/cf-panel\r\nX-Hidden: value','']){
  const paths:string[]=[];
  assert.equal(await verifyAdminLoginPage(origin,async path=>{paths.push(path);return {status:307,location}}),false,location);
  assert.deepEqual(paths,['/admin/login']);
 }
 const called:string[]=[];
 assert.equal(await verifyAdminLoginPage(origin,async path=>{called.push(path);return {status:307,location:path==='/admin/login'?'/cf-panel':'/admin/login'}}),false);
 assert.deepEqual(called,['/admin/login','/cf-panel']);
});
test('redirected login must actually render 200 with noindex AND nofollow; error/unsupported redirect fails closed',async()=>{
 for(const result of [{status:404,robotsTag:protectedRobots},{status:500,robotsTag:protectedRobots},{status:200},{status:200,robotsTag:'noindex'},{status:200,robotsTag:'nofollow'},{status:200,robotsTag:'index, follow'}]){
  assert.equal(await verifyAdminLoginPage(origin,async path=>path==='/admin/login'?{status:307,location:'/cf-panel'}:result),false);
 }
 let calls=0;
 assert.equal(await verifyAdminLoginPage(origin,async()=>{calls++;return {status:304,location:'/cf-panel'}}),false);assert.equal(calls,1);
 assert.equal(await verifyAdminLoginPage('http://external.example:19000',async()=>{throw Error('must not fetch')}),false);
});
