import type {CarrierPort, Target} from './core.mjs';
export function chatgptCarrier(callTool: (input: {name: string; arguments: {target: Target; request: unknown}}, signal: AbortSignal) => Promise<unknown>): CarrierPort;
