// Deliberate negative tests of OS restrictions, run separately from zero-effect runs.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import net from 'node:net';
import { spawnSync } from 'node:child_process';
const release=process.cwd();
assert.throws(()=>fs.writeFileSync(release+'/uncommitted-write','forbidden'),e=>['EACCES','EPERM'].includes(e.code));
assert.throws(()=>fs.chmodSync(release+'/empty-openssl.cnf',0o777),e=>['EACCES','EPERM'].includes(e.code));
assert.throws(()=>fs.readFileSync(release+'/../denied-sentinel'),e=>['EACCES','EPERM'].includes(e.code));
for(const host of ['127.0.0.1','::1']) {
  await new Promise((resolve,reject)=>{const socket=net.connect({host,port:9});socket.on('connect',()=>{socket.destroy();reject(Error('network escaped'));});socket.on('error',e=>{assert(['EACCES','EPERM'].includes(e.code));resolve();});});
}
const child=spawnSync(release+'/node',['-e','process.exit(0)']);
assert(child.error && ['EACCES','EPERM'].includes(child.error.code));
console.log(JSON.stringify({os_only:true,filesystem_write_denied:true,metadata_denied:true,uncommitted_read_denied:true,ipv4_denied:true,ipv6_denied:true,process_denied:true}));
