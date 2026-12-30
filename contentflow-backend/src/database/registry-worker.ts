import {workerData,type MessagePort} from 'node:worker_threads';
import pg from 'pg';
import {openRegistryClient} from './registry-config.js';
import type {Value} from './connection.js';

const {port,signal,folder,database}=workerData as {port:MessagePort;signal:Int32Array;folder:string;database:string};
let client:pg.Client|undefined;
let transaction=false;
let disconnected=false;
function reply(value:unknown){
 port.postMessage(value);
 Atomics.store(signal,0,1);
 Atomics.notify(signal,0);
}
async function connect(){
 const connection=await openRegistryClient(folder,database);
 connection.on('error',()=>{disconnected=true});
 return connection;
}
port.on('message',async({sql,args}:{sql:string;args:Value[]})=>{
 try{
  if(sql==='CLOSE'){
   await client?.end();
   reply({rows:[],changes:0});
   port.close();
   return;
  }
  if(disconnected){
   if(transaction)throw Error('Transaction connection lost');
   client=undefined;
   disconnected=false;
  }
  client??=await connect();
  if(sql==='BEGIN'){
   await client.query('BEGIN');
   transaction=true;
   await client.query('SELECT pg_advisory_xact_lock(55434)');
   reply({rows:[],changes:0});
   return;
  }
  const result=await client.query({text:sql,values:args,types:{
   getTypeParser(oid,format){
    if(oid===20)return (value:string)=>Number(value);
    return pg.types.getTypeParser(oid,format);
   }
  }});
  if(sql==='COMMIT'||sql==='ROLLBACK')transaction=false;
  reply({rows:result.rows,changes:result.rowCount??0});
 }catch(error){
  const code=(error as {code?:string}).code;
  if(!transaction&&(!code||code.startsWith('08')||code==='57P01')){
   await client?.end().catch(()=>{});
   client=undefined;
  }
  reply({error:code??'REGISTRY_ERROR'});
 }
});
