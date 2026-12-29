import type {Binding,Target} from './core.mjs';
export interface ConnectionSelection {readonly id:string;readonly generation:number;readonly route:string}
export function connectionSelection(value:unknown):ConnectionSelection;
export type ConnectionProtocol = 'climax.native/1' | 'climax.native/2' | 'climax.host-control/1';
export interface NamedBinding<Q=unknown,R=unknown> extends Binding<Q,R> {
  readonly protocol:ConnectionProtocol;
  routing(request:Q,selected:Target):{readonly target:Target|null;readonly broker:{readonly ref:string;readonly generation:string}|null};
}
export class NamedConnectionClient<Q=unknown,R=unknown> {
  constructor(configuration:unknown,ports:Record<string,{exchange(request:Q,target:Target,signal:AbortSignal,connection:ConnectionSelection):Promise<R>}>,binding:NamedBinding<Q,R>|readonly NamedBinding<Q,R>[]);
  dispatch(selection:ConnectionSelection,target:Target,input:Q,signal:AbortSignal):Promise<R>;
}
