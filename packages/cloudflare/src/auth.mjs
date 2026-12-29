import {createRemoteJWKSet,jwtVerify} from 'jose';
import {CarrierError,requireCarrier,selectedTarget,carrierConfiguration} from '../../carriers/src/core.mjs';
const keys=new Map();
export function configuration(env){
  const origin=new URL(env.PUBLIC_ORIGIN);
  const issuer=new URL(env.ACCESS_ISSUER);
  const endpoint=new URL(env.CLIMAX_MCP_URL);
  for(const u of [origin,issuer,endpoint])requireCarrier(u.protocol==='https:'&&!u.username&&!u.password&&!u.search&&!u.hash,'invalid_configuration');
  requireCarrier(origin.href===origin.origin+'/'&&issuer.href===issuer.origin+'/','invalid_configuration');
  requireCarrier(issuer.hostname.endsWith('.cloudflareaccess.com')&&env.ACCESS_AUD,'invalid_configuration');
  const targets=JSON.parse(env.CLIMAX_TARGETS).map(selectedTarget);
  requireCarrier(targets.length>0&&targets.length<=128&&new Set(targets.map(x=>JSON.stringify([x.project_id,x.host_ref,x.host_generation]))).size===targets.length,'invalid_configuration');
  const carriers=carrierConfiguration(JSON.parse(env.CLIMAX_CARRIERS));
  requireCarrier(carriers.cloudflare,'carrier_disabled');
  return {origin:origin.origin,issuer:issuer.origin,endpoint:endpoint.href,targets,carriers};
}
export async function authenticate(request,env,config){
  const jwt=request.headers.get('Cf-Access-Jwt-Assertion');
  if(!jwt)throw new CarrierError('unauthenticated');
  const url=config.issuer+'/cdn-cgi/access/certs';
  if(!keys.has(url))keys.set(url,createRemoteJWKSet(new URL(url)));
  let payload;
  try {({payload}=await jwtVerify(jwt,keys.get(url),{issuer:config.issuer,audience:env.ACCESS_AUD,algorithms:['RS256'],requiredClaims:['type','sub','exp','iat']}));}
  catch {throw new CarrierError('unauthenticated');}
  requireCarrier(payload.type==='app'&&typeof payload.sub==='string'&&payload.sub.length<=256,'unauthenticated');
  // Access service application JWTs have an empty sub. Only their verified
  // common_name identifies the service; raw service-token headers confer nothing.
  const service=payload.sub==='',identity=service?payload.common_name:payload.sub;
  requireCarrier(typeof identity==='string'&&identity.length>0&&identity.length<=256,'unauthenticated');
  // Separate explicit maps prevent a service Client ID from selecting a human
  // credential (or vice versa). CLImax authority is independently provisioned.
  const credentials=JSON.parse(service?(env.CLIMAX_SERVICE_CREDENTIALS??'{}'):env.CLIMAX_CREDENTIALS);
  const credential=Object.hasOwn(credentials,identity)?credentials[identity]:null;
  requireCarrier(credential&&((typeof credential.bearer==='string'&&credential.bearer.length>0)||Array.isArray(credential.native)&&credential.native.length>0),'denied');
  // Keep existing human object names; the tagged service tuple cannot collide
  // with any human string, including a string that resembles serialized JSON.
  return {sessionIdentity:service?['service',identity]:identity,expires:payload.exp,credential};
}
export function safeError(error){
  return error instanceof CarrierError&&['unauthenticated','denied','carrier_disabled','scope_changed','not_sent','delivery_unconfirmed','invalid_response','invalid_request','bounds_exceeded','unavailable','lookup_unavailable','bookmarks_full','settlement_pending','request_conflict'].includes(error.code)?error.code:'request_rejected';
}
export function json(value,status=200){return Response.json(value,{status,headers:{'Cache-Control':'no-store','X-Content-Type-Options':'nosniff'}});}
export async function digest(value){return [...new Uint8Array(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(value)))].map(x=>x.toString(16).padStart(2,'0')).join('');}
