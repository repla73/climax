// Offline build. No package acquisition, runtime activation or host configuration.
import { selectedRuntime } from './production/python-build-inputs.mjs';
import { build } from 'esbuild';
import { constants, createReadStream } from 'node:fs';
import { readFile, writeFile, mkdir, copyFile, readdir, stat, lstat, realpath } from 'node:fs/promises';
import { resolve, dirname, relative, join } from 'node:path';
import { createHash } from 'node:crypto';
const root=resolve(import.meta.dirname,'../..');
const out=resolve(process.argv[2] ?? 'packages/ingress/bundle');
const node=resolve(process.argv[3] ?? process.execPath);
const sha=b=>createHash('sha256').update(b).digest('hex');
async function fileHash(path){
  const hash=createHash('sha256');
  for await (const chunk of createReadStream(path,{highWaterMark:1024*1024}))hash.update(chunk);
  return hash.digest('hex');
}
const target=process.argv[4]??(process.platform==='linux' && process.arch==='x64'
  ? 'linux-x86_64-development' : 'linux-aarch64-qualified');
const aliases={
  'linux-aarch64-qualified':['linux-aarch64-glibc',true],
  'linux-x86_64-development':['linux-x86_64-glibc',false],
  'linux-aarch64-candidate':['linux-aarch64-glibc',false],
  'linux-x86_64-candidate':['linux-x86_64-glibc',false],
};
const choice=aliases[target];
if(!choice)throw Error('Exact target Node binary required');
const {row,lock:runtime}=await selectedRuntime(choice[0]);
const selected=row&&{arch:row.npm_cpu,digest:row.node_image_sha256,qualified:choice[1]};
if(!selected||process.versions.node!==runtime.node.version||process.arch!==selected.arch||await fileHash(node)!==selected.digest)
  throw Error('Exact target Node binary required');
const lockBytes=await readFile(join(root,'package-lock.json'));
const lock=JSON.parse(lockBytes);
const schema=await readFile(join(root,'schemas/climax/v1/contracts.schema.json'),'utf8');
const readSchema=await readFile(join(root,'schemas/climax/v1/control-read.schema.json'),'utf8');
await mkdir(out,{recursive:true});
if((await lstat(out)).isSymbolicLink())throw Error('Bundle directory cannot be a symlink');
const common={bundle:true,write:false,metafile:true,logLevel:'warning',absWorkingDir:root};
const widget=await build({...common,entryPoints:['packages/ingress/src/widget.ts'],platform:'browser',format:'iife',minify:true});
const html='<!doctype html><html><head><meta charset="utf-8"><title>CLImax status</title></head><body><p id="status" role="status">Waiting for operation status.</p><script>'+widget.outputFiles[0].text.replaceAll('</script','<\\/script')+'</script></body></html>';
const api=await build({...common,entryPoints:['packages/ingress/src/api.ts'],platform:'node',format:'esm',target:'node24',
  banner:{js:"import { createRequire as __createRequire } from 'node:module'; const require = __createRequire(import.meta.url);"},
  define:{CLIMAX_CONTROL_READ_SCHEMA:readSchema,CLIMAX_SCHEMA:schema,CLIMAX_WIDGET:JSON.stringify(html)}});
const chatgpt=await build({...common,entryPoints:['packages/workspace/src/carriers/chatgpt-bridge.ts'],platform:'node',format:'esm',target:'node24',
  banner:{js:"import { createRequire as __createRequire } from 'node:module'; const require = __createRequire(import.meta.url);"},
  define:{CLIMAX_CONTROL_READ_SCHEMA:readSchema,CLIMAX_SCHEMA:schema,CLIMAX_WIDGET:JSON.stringify(html)}});
const personal=await build({...common,entryPoints:['packages/workspace/src/carriers/personal-bridge.ts'],platform:'node',format:'esm',target:'node24',
  banner:{js:"import { createRequire as __createRequire } from 'node:module'; const require = __createRequire(import.meta.url);"},
  define:{CLIMAX_CONTROL_READ_SCHEMA:readSchema,CLIMAX_SCHEMA:schema}});
const provider=await build({...common,entryPoints:['packages/ingress/src/provider-bridge.ts'],platform:'node',format:'esm',target:'node24',
  banner:{js:"import { createRequire as __createRequire } from 'node:module'; const require = __createRequire(import.meta.url);"},
  define:{CLIMAX_CONTROL_READ_SCHEMA:readSchema,CLIMAX_SCHEMA:schema}});
const local=await build({...common,entryPoints:['packages/ingress/src/local-main.ts'],platform:'node',format:'esm',target:'node24',
  banner:{js:"import { createRequire as __createRequire } from 'node:module'; const require = __createRequire(import.meta.url);"},
  define:{CLIMAX_SCHEMA:schema}});
await writeFile(join(out,'local-cli.mjs'),local.outputFiles[0].contents);
await writeFile(join(out,'provider-bridge.mjs'),provider.outputFiles[0].contents);
await writeFile(join(out,'personal-bridge.mjs'),personal.outputFiles[0].contents);
await writeFile(join(out,'api.mjs'),api.outputFiles[0].contents);
await writeFile(join(out,'chatgpt-bridge.mjs'),chatgpt.outputFiles[0].contents);
await writeFile(join(out,'projection.html'),html);
await copyFile(node,join(out,'node'),constants.COPYFILE_FICLONE);
const modules=await realpath(join(root,'node_modules'));
const packages=new Map(), visited=new Set();
for(const bundle of [api,widget,chatgpt,personal,provider,local]){
  for(const file of Object.keys(bundle.metafile.inputs)){
    if(!file.includes('node_modules/'))continue;
    let path=dirname(resolve(root,file));
    const installed=relative(modules,path);
    if(installed.startsWith('../')||installed==='..')throw Error('Runtime package outside installed dependency root');
    // Different bridges often include hundreds of files from the same package.
    while(!visited.has(path)){
      if(path===modules)throw Error('Missing runtime package metadata: '+file);
      visited.add(path);
      try{
        const pkg=JSON.parse(await readFile(join(path,'package.json'),'utf8'));
        if(pkg.name&&pkg.version){packages.set(path,pkg);break;}
      }catch(error){if(error.code!=='ENOENT')throw error;}
      path=dirname(path);
    }
  }
}
const licenses=[];
for(const path of [...packages.keys()].sort()){
  const pkg=packages.get(path);
  const key='node_modules/'+relative(modules,path),entry=lock.packages[key];
  if(!entry?.integrity||entry.version!==pkg.version)throw Error('Unverified runtime package: '+key);
  const files=(await readdir(path)).filter(f=>/^(license|licence|copying|notice)/i.test(f));
  if(!files.length)throw Error('Missing license notice: '+pkg.name);
  const dest=join(out,'licenses',pkg.name.replaceAll('/','-'));await mkdir(dest,{recursive:true});
  for(const f of files)if((await stat(join(path,f))).isFile())await copyFile(join(path,f),join(dest,f));
  licenses.push({name:pkg.name,version:pkg.version,license:pkg.license,source:entry.resolved,integrity:entry.integrity});
}
await copyFile(join(dirname(dirname(node)),'LICENSE'),join(out,'NODE-LICENSE'));
const manifest={schema:'climax.m08-bundle/1',target,qualified:selected.qualified,node:runtime.node.version,mcp:'2025-11-25',apps:'2026-01-26',
  locks:{'package-lock.json':sha(lockBytes)},schema_sha256:sha(schema),control_read_schema_sha256:sha(readSchema),packages:licenses,
  imports:api.metafile.outputs[Object.keys(api.metafile.outputs)[0]].imports,files:{}};
async function walk(dir){
  for(const name of (await readdir(dir)).sort()){
    const p=join(dir,name),st=await lstat(p);
    if(st.isDirectory())await walk(p);
    else if(!st.isFile())throw Error('Nonregular bundle file');
    else if(p!==join(out,'manifest.json')){
      manifest.files[relative(out,p)]={bytes:st.size,sha256:await fileHash(p)};
    }
  }
}
await walk(out);
if(manifest.files.node?.sha256!==selected.digest)throw Error('Bundled Node binary differs from the selected target');
await writeFile(join(out,'manifest.json'),JSON.stringify(manifest,null,2)+'\n');
console.log('PASS M08 closed JS bundle + private Node, '+licenses.length+' runtime package notices');
