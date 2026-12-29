import type {Target} from './core.mjs';
import type {NamedBinding} from './connections.mjs';
import type {NativeApplicationRequest,NativeApplicationResponse} from '../../contracts/src/native-observations.generated.js';
export function nativeShape<T=unknown>(value:unknown,definition:string,bundle?:unknown):T;
export function nativeDigest(domain:string,value:unknown):string;
export function checkNativeV2Request(input:unknown,selected:Target):void;
export function parseNativeObservation(value:unknown,input:unknown,selected?:Target,expectedAttempt?:string|null):NativeApplicationResponse;
export const nativeV2Binding:NamedBinding<NativeApplicationRequest,NativeApplicationResponse>;
