// Match the existing M08 build-time schema injection for unbundled test modules.
import { readFileSync } from 'node:fs';
globalThis.CLIMAX_SCHEMA = JSON.parse(readFileSync(new URL('../../../schemas/climax/v1/contracts.schema.json', import.meta.url), 'utf8'));
globalThis.CLIMAX_CONTROL_READ_SCHEMA = JSON.parse(readFileSync(new URL('../../../schemas/climax/v1/control-read.schema.json', import.meta.url), 'utf8'));
export const { HostControlService, M01_OUTPUT_BATCH_STREAM_BYTES } = await import('../dist/host-control.js');
export const { ClimaxIngress } = await import('../dist/ingress.js');
