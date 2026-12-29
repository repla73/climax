import {directHttpCarrier} from './http.mjs';
/** Cloudflare authentication/route ownership is supplied by its deployment adapter.
 * The common Direct endpoint retains application admission and execution owners. */
export function cloudflareCarrier(endpoint, authenticate, fetcher) {
  return directHttpCarrier('cloudflare', endpoint, authenticate, fetcher);
}
