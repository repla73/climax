import { Ajv2020 } from 'ajv/dist/2020.js';
import { canonical } from './bytes.js';
import { CLIMAX_CONTROL_READ_SCHEMA } from './control-read-schema.generated.js';

// Embed the published contract at build time; never repair a producer payload.
const ajv = new Ajv2020({strict:true,strictTypes:false,strictTuples:false,ownProperties:true,
  coerceTypes:false,useDefaults:false,removeAdditional:false});
const check = ajv.compile(CLIMAX_CONTROL_READ_SCHEMA);
export function validNativeRead(value: unknown): boolean {
  // The strict wire parser uses null-prototype objects. AJV's object-const
  // equality compares constructors. Validate the exact canonical JSON value
  // with ordinary JSON prototypes; retain and return the original payload.
  return check(JSON.parse(canonical(value).toString('utf8')));
}
