import { IngressError, ingressAssert, throwIfAborted } from './errors.js';
import { INGRESS_LIMITS } from './limits.js';
import { asJsonObject } from './strict-json.js';
import { parse } from './bytes.js';

export async function readBoundedBody(
  chunks: AsyncIterable<Uint8Array>,
  options: {
    readonly signal?: AbortSignal;
    readonly maxBytes?: number;
    readonly maxChunks?: number;
  } = {},
): Promise<Uint8Array> {
  const maxBytes = options.maxBytes ?? INGRESS_LIMITS.maxMessageBytes;
  const maxChunks = options.maxChunks ?? 1_024;
  ingressAssert(Number.isSafeInteger(maxBytes) && maxBytes > 0,
    'bounds_exceeded', 'body byte limit is invalid');
  ingressAssert(Number.isSafeInteger(maxChunks) && maxChunks > 0,
    'bounds_exceeded', 'body chunk limit is invalid');
  throwIfAborted(options.signal);
  const iterator = chunks[Symbol.asyncIterator]();
  const retained: Uint8Array[] = [];
  let total = 0;
  let count = 0;
  let abort: () => void = () => {};
  let timer: ReturnType<typeof setTimeout> | undefined;
  const stopped = new Promise<never>((_, reject) => {
    abort = () => reject(new IngressError('cancelled'));
    timer = setTimeout(() => reject(new IngressError('body_timeout')), INGRESS_LIMITS.bodyMs);
    if (options.signal?.aborted) abort();
    else options.signal?.addEventListener('abort', abort, {once:true});
  });
  try {
    throwIfAborted(options.signal);
    for (;;) {
      const {done, value:chunk} = await Promise.race([iterator.next(), stopped]);
      if (done) break;
      ingressAssert(++count <= maxChunks, 'bounds_exceeded');
      ingressAssert(chunk instanceof Uint8Array && chunk.length > 0, 'protocol_invalid');
      total += chunk.length;
      ingressAssert(total <= maxBytes, 'bounds_exceeded');
      retained.push(Uint8Array.from(chunk));
    }
    throwIfAborted(options.signal);
    ingressAssert(total > 0, 'protocol_invalid');
    const result = new Uint8Array(total);
    let offset = 0;
    for (const chunk of retained) { result.set(chunk, offset); offset += chunk.length; }
    return result;
  } finally {
    clearTimeout(timer);
    options.signal?.removeEventListener('abort', abort);
    // Do not wait on an uncooperative producer after its bounded wait expired.
    void iterator.return?.().catch(() => {});
  }
}

export interface JsonRpcRequestEnvelope {
  readonly jsonrpc: '2.0';
  readonly id?: string | number;
  readonly method: string;
  readonly params?: unknown;
}

export function parseBoundedJsonRpcRequest(bytes: Uint8Array, allowNotification = false): JsonRpcRequestEnvelope {
  ingressAssert(bytes.length <= INGRESS_LIMITS.maxMessageBytes,
    'bounds_exceeded', 'JSON-RPC message exceeds limit');
  const value = asJsonObject(parse(bytes,false), 'JSON-RPC request');
  ingressAssert(value.jsonrpc === '2.0', 'protocol_invalid', 'unsupported JSON-RPC version');
  ingressAssert(
    (allowNotification && value.id === undefined && typeof value.method === 'string' && value.method.startsWith('notifications/'))
      || (typeof value.id === 'string' && value.id.length > 0 && value.id.length <= 128)
      || (Number.isSafeInteger(value.id)),
    'protocol_invalid',
    'JSON-RPC request id is invalid',
  );
  ingressAssert(typeof value.method === 'string' && value.method.length > 0 && value.method.length <= 128,
    'protocol_invalid', 'JSON-RPC method is invalid');
  const allowed = new Set(['jsonrpc', 'id', 'method', 'params']);
  for (const key of Object.keys(value)) {
    if (!allowed.has(key)) throw new IngressError('protocol_invalid', `unknown JSON-RPC field: ${key}`);
  }
  return Object.freeze({
    jsonrpc: '2.0',
    ...(value.id === undefined ? {} : {id:value.id as string | number}),
    method: value.method,
    ...(value.params === undefined ? {} : { params: value.params }),
  });
}
