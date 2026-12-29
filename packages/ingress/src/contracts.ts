import validators from '../../carriers/src/native-validators.generated.cjs';
import { canonical, need, Rejected } from './bytes.js';
import { CLIMAX_SCHEMA } from './contracts-schema.generated.js';

// Static generated M01 data works in both emitted modules and closed bundles.
export function shape<T>(value: unknown, definition: string): T {
  canonical(value);
  const version = CLIMAX_SCHEMA.$defs[definition]?.properties?.schema?.const;
  if (version && value && typeof value === 'object' && Object.hasOwn(value, 'schema'))
    need((value as {schema: unknown}).schema === version, 'unsupported_version');
  const check = validators[CLIMAX_SCHEMA.$id + '#/$defs/' + definition];
  need(check, 'unsupported_version');
  if (!check(value)) throw new Rejected(check.errors?.some(e => e.keyword.startsWith('x-climax-')) ? 'bounds_exceeded' : 'schema_invalid');
  return value as T;
}

/** The Apps structured result wraps the exact frozen M01 projection and its refs. */
export const projectionOutputJsonSchema = {
  type:'object' as const,properties:{projection:{$ref:'#/$defs/projection'}},
  required:['projection'],additionalProperties:false,
  $defs:Object.fromEntries(['projection','owner','positive','digest','id','generation']
    .map(name => [name,CLIMAX_SCHEMA.$defs[name]])),
};
