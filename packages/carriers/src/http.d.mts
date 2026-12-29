/** Declarations for direct, named and native backend HTTP transports. */
import type {Carrier,CarrierPort,Target} from './core.mjs';
import type {ConnectionSelection} from './connections.mjs';
export interface HttpAuthentication {readonly headers:HeadersInit;readonly credentials?:RequestCredentials}
export type Authenticate=(signal:AbortSignal)=>Promise<HttpAuthentication>;
export function directHttpCarrier(carrier:Carrier,endpoint:string,authenticate:Authenticate,fetcher?:typeof fetch):CarrierPort;
export function namedHttpCarrier(endpoint:string,authenticate:Authenticate,fetcher?:typeof fetch):{
  exchange(request:unknown,target:Target,signal:AbortSignal,connection:ConnectionSelection):Promise<unknown>;
};

export function nativeBackendHttpExchange(endpoint:string,authenticate:Authenticate,fetcher?:typeof fetch):(call:unknown,signal:AbortSignal)=>Promise<unknown>;
export function workerNativeTransport(endpoint:string,transport:typeof fetch):typeof fetch;
