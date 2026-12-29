/** A single JSON text item preserves both first-item and join-all-text clients.
 * It mirrors the selected compact/full/native result, never its outer metadata. */
export function personalResponseContent(result:Record<string,any>) {
  return [{type:'text',text:JSON.stringify(result)}];
}

/** Dedicated MCP collect presentation only, after the unchanged native response
 * validation. This does not change native records or run another collection. */
export function personalCollectResult(result:Record<string,any>,includeDetails=false):Record<string,any> {
  if(includeDetails)return result; // Complete legacy result, at its original paths.
  const {plan:_plan,receipt,settlement,debug,...compact}=result;
  // A validated retained diagnostic carries the disposition directly. It has
  // no process receipt, per-command exit vector or proof of physical cleanup.
  const diagnostic=result.schema==='climax.command-diagnostic/1';
  const disposition=diagnostic?result:settlement;
  const facts=diagnostic?result:receipt?.facts??settlement?.facts;
  return {...compact,...(typeof debug?.correlation_id==='string'?{correlation_id:debug.correlation_id}:{}),
    // null is unobserved, never false/complete/success inferred from IPC success.
    terminal:typeof disposition?.terminal==='boolean'?disposition.terminal:null,
    outcome:typeof disposition?.outcome==='string'?disposition.outcome:'outcome_unknown',
    output_truncated:typeof facts?.truncated==='boolean'?facts.truncated:null,
    // Native receipt or prestart-settlement fact, NOT status cancellation intent.
    physical_cancel:typeof facts?.cancel==='string'?facts.cancel:null};
}
