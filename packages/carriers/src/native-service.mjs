/** Non-owning adapter over an existing NativeRequests instance and its verified
 * WorkspaceSession. Both are supplied by the current carrier authenticator. */
import {CarrierClient, CarrierError, requireCarrier, selectedTarget, sameTarget} from './core.mjs';
import {nativeBinding} from './native.mjs';
export function nativeServiceClient(configuration, carrier, service, openSession, targets) {
  requireCarrier(service && typeof service.handle === 'function' && typeof openSession === 'function');
  requireCarrier(Array.isArray(targets) && targets.length > 0 && targets.length <= 128);
  const routes = targets.map(selectedTarget);
  requireCarrier(new Set(routes.map(t => t.host_ref)).size === routes.length);
  const port = {async exchange(request, selected, signal) {
    requireCarrier(routes.some(t => sameTarget(t, selected)), 'scope_changed');
    let lease;
    try { lease = await openSession(signal); }
    catch { throw new CarrierError('unauthenticated'); }
    requireCarrier(lease && typeof lease.release === 'function', 'unauthenticated');
    const session = lease.session;
    let dispatched = false, value, failed = false, failure;
    try {
      requireCarrier(session && typeof session.revalidate === 'function', 'unauthenticated');
      try { await session.revalidate(signal); }
      catch { throw new CarrierError('unauthenticated'); }
      if (signal.aborted) throw new CarrierError('not_sent');
      const reply = await service.handle(request, session, signal, () => { dispatched = true; });
      requireCarrier(reply && typeof reply.body === 'string'
        && new TextEncoder().encode(reply.body).length <= 1048576, 'invalid_response');
      await session.revalidate(signal);
      value = JSON.parse(reply.body);
    } catch (error) {
      failed = true; failure = error;
    } finally {
      try { await lease.release(); }
      catch (error) {
        // Cleanup cannot replace an existing admission/revalidation failure or
        // escape the dispatch fence. Release is not specified to be infallible.
        if (!failed) { failed = true; failure = error; }
      }
    }
    if (failed) {
      // Once the native service reaches its existing beforeDispatch boundary,
      // an error does not prove that submission or cancellation was absent.
      if (!dispatched && ['denied','unauthenticated','scope_changed','not_sent'].includes(failure?.code)) throw new CarrierError(failure.code);
      throw new CarrierError('delivery_unconfirmed');
    }
    return value;
  }};
  return new CarrierClient(configuration, {[carrier]: port}, nativeBinding);
}
