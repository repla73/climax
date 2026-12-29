/** Stable, strict consumer facade for the explicitly selected native /2 profile.
 * Parsing validates bindings only. Only NativeHostTransport.verifySettlement
 * creates a trusted fresh settlement result. */
export * from './native-observation.js';
export {NativeHostTransport} from './native-host.js';
