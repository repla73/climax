import type {Target} from './core.mjs';
import type {NativeApplicationResponse} from '../../contracts/src/native-observations.generated.js';
export {canonicalNative} from './native-v2-checks.mjs';
export type NativePortableDefinition =
  | 'native-application-request' | 'native-inventory-observation' | 'native-inspection-observation'
  | 'retry-selector' | 'recovery-hint' | 'native-backend-call' | 'native-backend-description'
  | 'native-backend-recovery' | 'native-backend-error' | 'native-backend-result' | 'target' | 'native-subject';
/** Only the explicit native /2 and backend roots in the portable registry. */
export function nativeShape<T=unknown>(value:unknown,definition:NativePortableDefinition,bundle?:unknown):T;
export function checkNativeV2Request(input:unknown,selected:Target):void;
export function parseNativeShape<T=unknown>(value:unknown,definition:NativePortableDefinition,bundle?:unknown):T;
export function nativeDigestWeb(domain:string,value:unknown):Promise<string>;
export function parseNativeObservationWeb(value:unknown,input:unknown,selected?:Target,expectedAttempt?:string|null):Promise<NativeApplicationResponse>;
