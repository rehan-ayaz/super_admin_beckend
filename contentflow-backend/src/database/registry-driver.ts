import {MessageChannel,receiveMessageOnPort,Worker} from 'node:worker_threads';
import {resolve} from 'node:path';
import type {Value} from './connection.js';
import {registryDatabase} from './registry-config.js';

type Result={rows:Record<string,Value>[];changes:number;error?:string};
// The local registry API has synchronous transaction callbacks. Keep the entire
// transaction on one connection, with bounded waits and no implicit write replay.
export class RegistryDriver{
 private readonly channel=new MessageChannel();
 private readonly signal=new Int32Array(new SharedArrayBuffer(4));
 private readonly worker:Worker;
 private closed=false;
 constructor(folder:string,database=registryDatabase){
  this.worker=new Worker(resolve('dist/database/registry-worker.js'),{
   execArgv:[],
   workerData:{port:this.channel.port2,signal:this.signal,folder,database},
   transferList:[this.channel.port2]
  });
  this.worker.on('error',()=>this.terminate());
  this.worker.unref();
  this.channel.port1.unref();
 }
 query(sql:string,args:Value[]=[]):Result{
  if(this.closed)throw Error('Registry connection closed');
  let count=0;
  const text=sql.replace(/\?/g,()=>'$'+(++count));
  if(count!==args.length)throw Error('Registry parameter count mismatch');
  Atomics.store(this.signal,0,0);
  this.channel.port1.postMessage({sql:text,args});
  if(Atomics.wait(this.signal,0,0,10000)==='timed-out'){
   this.terminate();
   throw Error('PostgreSQL registry timeout');
  }
  const result=receiveMessageOnPort(this.channel.port1)?.message as Result|undefined;
  if(!result){this.terminate();throw Error('Registry response missing')}
  if(result.error)throw Object.assign(Error('PostgreSQL registry operation failed'),{code:result.error});
  return result;
 }
 private terminate(){
  this.closed=true;
  this.channel.port1.close();
  void this.worker.terminate();
 }
 close(){
  if(this.closed)return;
  try{this.query('CLOSE')}finally{this.terminate()}
 }
}
