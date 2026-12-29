"""OpenAI personal stdio adapter's modern MCP wire compatibility.

Only the selected personal adapter constructs these classes. Native admission,
transport authentication, auditing and operation ownership remain outside the
wire protocol. Modern metadata is descriptive input, never identity evidence.
"""
from __future__ import annotations

from collections.abc import Mapping

from arch_gpt.mcp.http import McpHttpApplication
from arch_gpt.mcp.protocol import ProtocolError, SemanticMcpProtocol

MODERN_VERSION = '2026-07-28'
META_PREFIX = 'io.modelcontextprotocol/'
VERSION_KEY = META_PREFIX + 'protocolVersion'
CAPABILITIES_KEY = META_PREFIX + 'clientCapabilities'
INFO_KEY = META_PREFIX + 'clientInfo'
SERVER_INFO_KEY = META_PREFIX + 'serverInfo'


def modern_request(message: Mapping) -> bool:
    """Explicit metadata selects modern semantics, even on a legacy process."""
    params = message.get('params')
    meta = params.get('_meta') if isinstance(params, Mapping) else None
    return message.get('method') == 'server/discover' or (
        isinstance(meta, Mapping) and bool({VERSION_KEY, CAPABILITIES_KEY, INFO_KEY} & meta.keys())
    )


class OpenAiMcpProtocol(SemanticMcpProtocol):
    def handle(self, session, message):
        if modern_request(message):
            return self.handle_modern(message)
        return super().handle(session, message)

    def handle_modern(self, message):
        """Every request supplies its own version/capabilities; no session writes."""
        request_id = message.get('id')
        notification = 'id' not in message
        try:
            self._validate_message(message)
            params = message.get('params', {})
            meta = params.get('_meta')
            if (not isinstance(meta, Mapping) or not isinstance(meta.get(VERSION_KEY), str)
                    or not meta[VERSION_KEY] or not isinstance(meta.get(CAPABILITIES_KEY), Mapping)):
                raise ProtocolError(-32602, 'Required MCP version and client capabilities are missing or invalid')
            info = meta.get(INFO_KEY)
            if INFO_KEY in meta and (not isinstance(info, Mapping)
                    or not isinstance(info.get('name'), str) or not isinstance(info.get('version'), str)):
                raise ProtocolError(-32602, 'Invalid clientInfo')
            if meta[VERSION_KEY] != MODERN_VERSION:
                response = self.error_response(request_id, -32022, 'Unsupported protocol version')
                response['error']['data'] = {'requested': meta[VERSION_KEY], 'supported': self.versions()}
                return None if notification else response
            method = message['method']
            if notification:
                # No acknowledgement, no legacy initialization, no execution.
                # Native operation cancellation uses its explicit owner-bound tool.
                return None
            if method == 'server/discover':
                self._validate_meta_only(params)
                result = {'supportedVersions': self.versions(), 'capabilities': {'tools': {}},
                          'instructions': self.instructions(), 'ttlMs': 0, 'cacheScope': 'private'}
            elif method == 'ping':
                self._validate_meta_only(params)
                result = {}
            elif method == 'tools/list':
                result = {**self._list_tools(params), 'ttlMs': 0, 'cacheScope': 'private'}
            elif method == 'tools/call':
                if (set(params) - {'name', 'arguments', '_meta'} or not isinstance(params.get('name'), str)
                        or not isinstance(params.get('arguments', {}), Mapping)):
                    raise ProtocolError(-32602, 'Invalid tool call params')
                # Wire-only metadata does not cross into the native command.
                result = self._call_tool({k: v for k, v in params.items() if k != '_meta'})
            else:
                raise ProtocolError(-32601, 'Method not found')
            result = {**result, 'resultType': 'complete',
                      '_meta': {**result.get('_meta', {}), SERVER_INFO_KEY: self.server_info()}}
            return {'jsonrpc': '2.0', 'id': request_id, 'result': result}
        except ProtocolError as exc:
            # Modern MCP reserves the historical native error codes. Preserve
            # their application meaning outside the JSON-RPC reserved range.
            code = {-32001: 1001, -32002: 1003, -32003: 1013}.get(exc.code, exc.code)
            return None if notification else self.error_response(request_id, code, exc.message, exc.data)
        except Exception:
            return None if notification else self.error_response(request_id, -32603, 'Internal error')

    def versions(self):
        return [MODERN_VERSION, *sorted(self.supported_protocol_versions, reverse=True)]


class OpenAiMcpHttpApplication(McpHttpApplication):
    """Internal ASGI envelope under the unchanged protected personal middleware.

    This adapter is not a public HTTP endpoint. stdio has no header layer; the
    outer stdio transport only supplies a synthetic session for legacy traffic.
    """
    async def _dispatch(self, headers, message, send):
        selected = modern_request(message) or (
            'mcp-session-id' not in headers
            and message.get('method') not in {'initialize', 'notifications/initialized'}
        )
        if not selected:
            await super()._dispatch(headers, message, send)
            return
        if 'mcp-session-id' in headers:
            response = self.protocol.error_response(message.get('id'), -32602, 'Modern MCP is sessionless')
        elif 'mcp-protocol-version' in headers:
            # No provider HTTP headers belong on this private stdio envelope.
            response = self.protocol.error_response(message.get('id'), -32602, 'Unexpected protocol header on stdio')
        else:
            response = self.protocol.handle_modern(message)
        if 'id' not in message:
            await self._respond(send, 202, b'')
        else:
            code = (response or {}).get('error', {}).get('code')
            await self._respond_json(send, 400 if code in {-32600, -32602, -32022} else 200, response or {})
