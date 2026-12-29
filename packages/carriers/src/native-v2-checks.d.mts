import type {Target} from './core.mjs';
import type {NativeApplicationResponse} from '../../contracts/src/native-observations.generated.js';
export function canonicalNative(value:unknown):string|undefined;
export function nativeDigestPrefix(domain:string):string;
export function nativeDigestBytes(domain:string,value:unknown):Uint8Array;
interface Validator { (value:unknown):boolean; errors?:ReadonlyArray<{keyword:string}>|null }
export interface NativeV2Checks {
  nativeShape<T=unknown>(value:unknown,definition:string,bundle?:unknown):T;
  checkNativeV2Request(input:unknown,selected:Target):void;
  /** Internal checker; adapters must supply the exact requested digest. */
  nativeObservationChecks(value:unknown,input:unknown,selected?:Target,expectedAttempt?:string|null):Generator<Readonly<{domain:string;value:unknown}>,NativeApplicationResponse,string>;
}
export function nativeV2Checks(validators:Readonly<Record<string,Validator|undefined>>):NativeV2Checks;
