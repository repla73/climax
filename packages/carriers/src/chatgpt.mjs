import {CarrierError, requireCarrier} from './core.mjs';
/** Use the authenticated MCP/App SDK call owned by the ChatGPT carrier. */
export function chatgptCarrier(callTool) {
  requireCarrier(typeof callTool === 'function', 'invalid_configuration');
  return Object.freeze({async exchange(request, target, signal) {
    if (signal.aborted) throw new CarrierError('not_sent');
    const result = await callTool({name:'climax_host_control', arguments:{target, request}}, signal);
    requireCarrier(result && !result.isError && result.structuredContent, 'delivery_unconfirmed');
    requireCarrier(Object.keys(result.structuredContent).length === 1
      && Object.hasOwn(result.structuredContent, 'response'), 'invalid_response');
    return result.structuredContent.response;
  }});
}
