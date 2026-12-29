// Admit the complete private Python + build-backend tree before running Python.
import { readFile, lstat, readdir } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import { resolve, join, relative, isAbsolute } from 'node:path';
const sha = raw => createHash('sha256').update(raw).digest('hex');

export async function selectedRuntime(target) {
  const registry=JSON.parse(await readFile(new URL('../../../schemas/climax/v1/linux-targets.json',import.meta.url)));
  if(!Object.hasOwn(registry.targets,target))throw Error('unsupported_platform');
  const selected=registry.targets[target].runtime_inputs;
  if(!/^[A-Za-z0-9._-]+\.json$/.test(selected.file))throw Error('runtime_lock_identity');
  const raw=await readFile(new URL(selected.file,import.meta.url));
  if(sha(raw)!==selected.sha256)throw Error('runtime_lock_identity');
  const lock=JSON.parse(raw);
  if(lock.target!==target||lock.schema!=='climax.portable-runtime-inputs/1')throw Error('runtime_lock_identity');
  return {lock,row:registry.targets[target]};
}

async function expectedVersions(target) {
  const {lock}=await selectedRuntime(target);
  const backends=lock.wheels.filter(row=>row.purpose==='build');
  if(!/^3\.13\.\d+$/.test(lock.python.version)
      ||backends.length!==1||backends[0].name!=='setuptools')throw Error('python_build_contract');
  return {version:lock.python.version,backend:{name:'setuptools',version:backends[0].version}};
}

// build.mjs is ARM64. The target is independent of the machine doing verification.
export async function verifyPythonBuild({python, lockPath, lockSha256, target='linux-aarch64-glibc'}) {
  if(!/^[0-9a-f]{64}$/.test(lockSha256 ?? '')) throw Error('python_build_lock_digest_required');
  const raw=await readFile(lockPath);
  if(sha(raw)!==lockSha256) throw Error('python_build_lock_identity');
  const lock=JSON.parse(raw);
  const required=await expectedVersions(target);
  if(Object.keys(lock).sort().join()!==['schema','version','backend','root','python','files'].sort().join()
      ||lock.schema!=='climax.python-build-inputs/1'||lock.version!==required.version
      ||JSON.stringify(lock.backend)!==JSON.stringify(required.backend)) throw Error('python_build_contract');
  if(typeof lock.root!=='string'||!isAbsolute(lock.root)||resolve(lock.root)!==lock.root
      ||typeof lock.python!=='string'||isAbsolute(lock.python)||lock.python.split('/').includes('..')
      ||resolve(python)!==join(lock.root,lock.python)) throw Error('python_build_root');
  const expected=new Map();
  for(const row of lock.files) {
    if(Object.keys(row).sort().join()!=='path,sha256'||typeof row.path!=='string'||!row.path||isAbsolute(row.path)
        ||resolve(lock.root,row.path)!==join(lock.root,row.path)||row.path.split('/').some(p=>p==='..'||p==='.')
        ||!/^[0-9a-f]{64}$/.test(row.sha256)||expected.has(row.path))throw Error('python_build_file');
    expected.set(row.path,row.sha256);
  }
  if(!expected.has(lock.python)||![...expected.keys()].some(p=>p.endsWith('/setuptools/build_meta.py'))
      ||![...expected.keys()].some(p=>p.endsWith(`/setuptools-${required.backend.version}.dist-info/METADATA`))) throw Error('python_backend_missing');
  const seen=new Set();
  async function walk(dir) {
    const st=await lstat(dir);if(!st.isDirectory()||st.isSymbolicLink()||(st.mode&0o022))throw Error('python_build_directory');
    for(const name of await readdir(dir)) {
      const path=join(dir,name),info=await lstat(path);
      if(info.isDirectory()) {await walk(path);continue;}
      const rel=relative(lock.root,path);
      if(!info.isFile()||info.nlink!==1||info.mode&0o022||expected.get(rel)!==sha(await readFile(path)))throw Error('python_build_payload:'+rel);
      seen.add(rel);
    }
  }
  await walk(lock.root);
  if(seen.size!==expected.size)throw Error('python_build_inventory');
  return {schema:lock.schema,lock_sha256:lockSha256,version:lock.version,backend:lock.backend,
          python_sha256:expected.get(lock.python),files:lock.files};
}
