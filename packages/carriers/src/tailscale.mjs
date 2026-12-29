import {directHttpCarrier} from './http.mjs';
/** Tailscale authentication/route ownership is supplied by its deployment adapter.
 * The common Direct endpoint retains application admission and execution owners. */
export function tailscaleCarrier(endpoint, authenticate, fetcher) {
  return directHttpCarrier('tailscale', endpoint, authenticate, fetcher);
}
