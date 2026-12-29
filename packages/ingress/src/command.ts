/** High-level command input -> existing unsigned native request. No execution,
 * grant, request replay, owner selection or provider identity lives here. */
import {createHash} from 'node:crypto';
import {need} from './bytes.js';

// The native supervisor enforces these per-execution caps independently of the
// profile's authorization ceiling (crates/supervisor/src/model.rs). Choosing a
// smaller request never widens the grant; callers receive the effective limits.
const nativeCaps:Record<string,number>={wall_ms:10000,cpu_ms:10000,disk_bytes:16777216,
  stdout_bytes:65536,stderr_bytes:65536,memory_bytes:536870912,open_files:256,pids:4096};
function object(v:unknown):Record<string,any>{need(v!==null&&typeof v==='object'&&!Array.isArray(v),'invalid_command');return v as Record<string,any>;}
function strings(v:unknown):string[]{need(Array.isArray(v)&&v.length<=1024&&v.every(x=>typeof x==='string'&&!x.includes('\0')&&Buffer.byteLength(x)<=65536),'invalid_command');return v;}
export async function commandRequest(profile:Record<string,any>, input:Record<string,any>, epoch:string, now=Date.now(), materials:unknown=[]) {
  need(Object.keys(input).every(k=>['request_id','commands','sequence','environment','timeout_ms'].includes(k)),'invalid_command');
  need(typeof input.request_id==='string'&&/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(input.request_id),'invalid_request_id');
  need(Array.isArray(input.commands)&&input.commands.length>0&&input.commands.length<=32,'invalid_command');
  const commands=[];
  for(const raw of input.commands){
    const c=object(raw);need(['exec','shell','script'].includes(c.kind),'invalid_command');
    const fields=c.kind==='exec'?['kind','executable','argv']:c.kind==='shell'?['kind','executable','command','args']:['kind','executable','content','args'];
    need(Object.keys(c).every(k=>fields.includes(k)),'invalid_command');
    const executable=c.executable??(c.kind==='exec'?undefined:profile.shell);
    need(Array.isArray(materials),'invalid_executable');
    const matched=materials.filter(m=>m?.path===executable);
    need(matched.length===1&&typeof matched[0].sha256==='string'&&/^[0-9a-f]{64}$/.test(matched[0].sha256),'invalid_executable');
    // Inventory is descriptive, never authority. Refuse legacy/unqualified rows
    // and incompatible sealed roles; the native binding check remains mandatory.
    need(['executable','interpreter'].includes(matched[0].role),'unqualified_material_role');
    need(matched[0].role===(c.kind==='exec'?'executable':'interpreter'),'unsupported_material_role');
    const executable_digest=matched[0].sha256;
    if(c.kind==='exec')commands.push({kind:'exec',executable,executable_digest,argv:[executable,...strings(c.argv??[])]});
    else if(c.kind==='shell'){
      need(typeof c.command==='string'&&!c.command.includes('\0')&&Buffer.byteLength(c.command)<=65536,'invalid_command');
      commands.push({kind:'shell',executable,executable_digest,argv_prefix:[executable,'-c'],command:c.command,argv_suffix:strings(c.args??[])});
    }else{
      need(typeof c.content==='string'&&Buffer.byteLength(c.content)<=65536,'invalid_command');
      const raw=Buffer.from(c.content);
      commands.push({kind:'script',executable,executable_digest,argv_prefix:[executable],content_hex:raw.toString('hex'),content_digest:createHash('sha256').update(raw).digest('hex'),script_handle_role:'script-'+commands.length,argv_suffix:strings(c.args??[])});
    }
  }
  const bounds=structuredClone(profile.bounds);
  const limits=object(bounds.limits);
  for(const [name,cap] of Object.entries(nativeCaps)) {
    need(Number.isSafeInteger(limits[name])&&limits[name]>0,'command_limit');
    limits[name]=Math.min(limits[name],cap);
  }
  // The native supervisor requires these floors; never raise a narrower grant.
  need(limits.memory_bytes>=16777216&&limits.open_files>=16,'command_limit');
  need(Number.isSafeInteger(profile.timeout_ms)&&profile.timeout_ms>0,'command_limit');
  const timeout=input.timeout_ms??Math.min(profile.timeout_ms,limits.wall_ms);
  need(Number.isSafeInteger(timeout)&&timeout>0&&timeout<=profile.timeout_ms&&timeout<=limits.wall_ms,'command_limit');
  bounds.lifetime={kind:'bounded',deadline_ms:now+timeout};
  const identity=structuredClone(profile.identity);
  for(const k of ['principal','principal_generation','membership_revision','authority_generation'])delete identity[k];
  identity.policy_epoch=epoch;
  const sequence=input.sequence??'stop_on_failure';need(['stop_on_failure','continue'].includes(sequence),'invalid_command');
  const environment=input.environment??[];
  need(Array.isArray(environment)&&environment.length<=128&&environment.every(e=>e&&Object.keys(e).length===2&&typeof e.name==='string'&&/^[A-Za-z_][A-Za-z0-9_]*$/.test(e.name)&&typeof e.value==='string'&&!e.value.includes('\0')),'invalid_environment');
  need(new Set(environment.map(e=>e.name)).size===environment.length,'invalid_environment');
  const sortedEnvironment=[...environment].sort((a,b)=>a.name<b.name?-1:a.name>b.name?1:0);
  return {schema:'climax.public-request/2',retry:{schema:'climax.retry-identity/2',namespace:'configured-command',scope:bounds.scope,key:input.request_id,request_contract:'climax.public-request/2'},
    target_identity:identity,bounds,invocation:{commands,sequence,cwd:{path:profile.workspace,root_identity:profile.identity.workspace.root_identity},environment:sortedEnvironment.map(e=>({...e,kind:'literal'})),ambient_environment:false,stdin:{kind:'none'}}};
}
