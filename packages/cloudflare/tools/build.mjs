import {build} from 'esbuild';
import {readFile,mkdir,writeFile} from 'node:fs/promises';
import {resolve} from 'node:path';
import {Ajv2020} from 'ajv/dist/2020.js';
import standalone from 'ajv/dist/standalone/index.js';
import {_} from 'ajv/dist/compile/codegen/index.js';
const root=resolve(import.meta.dirname,'../../..'),out=resolve(root,'packages/cloudflare/dist');
const schema=JSON.parse(await readFile(resolve(root,'schemas/climax/v1/contracts.schema.json')));
const reads=JSON.parse(await readFile(resolve(root,'schemas/climax/v1/control-read.schema.json')));
// Workers forbid runtime code generation. Precompile the ORIGINAL schemas and
// preserve the shared validators; this shim replaces only AJV's compiler API.
const ajv=new Ajv2020({strict:true,strictTypes:false,strictTuples:false,ownProperties:true,
  coerceTypes:false,useDefaults:false,removeAdditional:false,code:{source:true,esm:true}});
ajv.addKeyword({keyword:'x-climax-canonical-max-bytes',schemaType:'number',code(c){
  c.fail(_`new TextEncoder().encode(JSON.stringify(${c.data})).length > ${c.schema}`);
}});
ajv.addKeyword({keyword:'x-climax-argv-max-items',schemaType:'number',code(c){
  c.fail(_`(${c.data}.kind === "exec" ? ${c.data}.argv.length : ${c.data}.argv_prefix.length + 1 + ${c.data}.argv_suffix.length) > ${c.schema}`);
}});
ajv.addSchema(schema);ajv.addSchema(reads,'native-read');
const exports={},names={};let n=0;
for(const key of Object.keys(schema.$defs)){const ref=schema.$id+'#/$defs/'+key;exports['v'+n]=ref;names[ref]='v'+n++;}
exports.nativeRead='native-read';
await mkdir(out,{recursive:true});
await writeFile(resolve(out,'validators.mjs'),standalone(ajv,exports));
const shim=`import * as v from './validators.mjs';
const names=${JSON.stringify(names)};
export class Ajv2020 {addKeyword(){return this;} addSchema(){return this;}
 getSchema(ref){return v[names[ref]];} compile(){return v.nativeRead;}}
`;
await writeFile(resolve(out,'ajv.mjs'),shim);
const browser=await build({entryPoints:[resolve(root,'packages/cloudflare/src/browser.mjs')],bundle:true,write:false,format:'esm',platform:'browser'});
const result=await build({absWorkingDir:root,entryPoints:['packages/cloudflare/src/worker.mjs'],outfile:resolve(out,'worker.mjs'),
  bundle:true,format:'esm',platform:'node',target:'es2023',external:['cloudflare:*','node:*'],metafile:true,
  define:{CLIMAX_SCHEMA:JSON.stringify(schema),CLIMAX_CONTROL_READ_SCHEMA:JSON.stringify(reads),CARRIER_BROWSER:JSON.stringify(browser.outputFiles[0].text)},
  plugins:[{name:'precompiled-shared-schemas',setup(b){b.onResolve({filter:/^ajv\/dist\/2020\.js$/},args=>{
    if(args.importer.includes('/packages/ingress/'))return {path:resolve(out,'ajv.mjs')};
  });}}]});
await writeFile(resolve(out,'inputs.json'),JSON.stringify(Object.keys(result.metafile.inputs).sort(),null,2)+'\n');
console.log('Cloudflare Worker built with accepted shared carrier and precompiled canonical schemas');
