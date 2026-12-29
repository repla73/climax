import type {Target} from './core.mjs';
import type {NamedBinding} from './connections.mjs';
export interface Owner {
  readonly runtime: 'climax-target' | 'legacy-python'; readonly broker_ref: string;
  readonly broker_generation: string; readonly store_uuid: string;
  readonly store_generation: string; readonly operation_id: string;
}
export interface OperationBookmark {readonly target: Target; readonly owner: Owner; readonly cursor: number}
export function nativeOwner(value: unknown): Owner;
export function sameOwner(a: Owner, b: Owner): boolean;
export function checkNativeRequest(input: unknown, selected: Target): void;
export function checkNativeResponse(value: unknown, input: unknown): void;
export const nativeBinding: NamedBinding;
export function operationBookmark(target: Target, owner: unknown, cursor?: number): OperationBookmark;
export function readOperationBookmark(value: unknown, expectedTarget: Target): OperationBookmark;
