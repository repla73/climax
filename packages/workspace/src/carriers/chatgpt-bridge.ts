/** One bounded MCP exchange on stdin/stdout. No listener, operation store or
 * automatic resubmission. Reconnection always goes back to M08's broker. */
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { CallToolResultSchema, type CallToolResult } from '@modelcontextprotocol/sdk/types.js';
import { callerContext } from '../../../ingress/src/mcp.js';
import { readBoundedBody } from '../../../ingress/src/body.js';
import { parseReadJsonBytes } from '../../../ingress/src/strict-json.js';
import { createChatGptCarrier, type ChatGptConfiguration } from './chatgpt.js';

try {
  const input=parseReadJsonBytes(await readBoundedBody(process.stdin,{maxBytes:2097152,maxChunks:4096})) as {
    config:ChatGptConfiguration;method:'tools/list'|'tools/call'|'resources/list'|'resources/read';
    params:Record<string,unknown>;authorization?:string;
  };
  if(!['tools/list','tools/call','resources/list','resources/read'].includes(input.method)) throw Error('method');
  const carrier=createChatGptCarrier(input.config);
  const client=new Client({name:'climax-chatgpt-production',version:'1.0.0'});
  const [clientTransport,serverTransport]=InMemoryTransport.createLinkedPair();
  await carrier.server.connect(serverTransport); await client.connect(clientTransport);
  try {
    const result=input.method==='tools/list' ? await client.listTools() :
      input.method==='resources/list' ? await client.listResources() :
      input.method==='resources/read' ? await client.readResource(input.params as {uri:string}) :
      await callerContext.run(await carrier.precheck(input.authorization),()=>client.request(
        {method:'tools/call',params:input.params as {name:string;arguments?:Record<string,unknown>}},CallToolResultSchema));
    if(input.method==='tools/list' && 'tools' in result) {
      // SDK Client.listTools strips extension fields; restore the M08 descriptor
      // mirror used by OpenAI, without defining another tool/schema catalog.
      for(const tool of result.tools as { _meta?: {securitySchemes?:unknown} }[])
        Object.assign(tool,{securitySchemes:tool._meta?.securitySchemes});
    }
    const observed=carrier.observation();
    if(input.method==='tools/call' && observed?.inspection && 'content' in result && !result.isError) {
      // M08 structuredContent stays the exact validated projection. Carry the
      // broker's existing attempt/output/result evidence, without settling it.
      const toolResult=result as CallToolResult;
      toolResult._meta={...toolResult._meta,'climax/inspection':observed.inspection};
      if(observed.inspection.output)toolResult.content.push({type:'text',text:JSON.stringify({
        owner:observed.inspection.owner,attempt_id:observed.inspection.attempt_id,
        output:observed.inspection.output,output_digest:observed.inspection.output_digest})});
    }
    const bytes=JSON.stringify(result);if(Buffer.byteLength(bytes)>1048576)throw Error('response_limit');
    process.stdout.write(bytes);
  } finally { await client.close(); await carrier.server.close(); }
} catch {
  // Never emit input, bearer bytes, process stderr or broker responses on failure.
  process.stdout.write('{"isError":true,"content":[{"type":"text","text":"carrier_unavailable_or_unauthorized"}]}');
  process.exitCode=1;
}
