import type {CarrierPort} from './core.mjs';
export function cloudflareCarrier(endpoint: string, authenticate: (signal: AbortSignal) => Promise<{headers?: HeadersInit; credentials?: RequestCredentials}>, fetcher?: typeof fetch): CarrierPort;
