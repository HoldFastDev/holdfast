/** Error code used for every error the proxy itself generates. */
export const PROXY_ERROR_CODE = -32000;
/** JSON-RPC 2.0's code for a method the server doesn't offer. */
export const METHOD_NOT_FOUND_CODE = -32601;
/** The request is paused, not failed: a human must approve it (poll the approval status). */
export const HELD_FOR_APPROVAL_CODE = -32001;

export type JsonRpcId = string | number | null;
export type JsonRpcParams = unknown[] | Record<string, unknown>;

export interface JsonRpcRequest {
  jsonrpc: '2.0';
  id: JsonRpcId;
  method: string;
  params?: JsonRpcParams;
}

export interface JsonRpcErrorObject {
  code: number;
  message: string;
  data?: unknown;
}

export interface JsonRpcSuccess {
  jsonrpc: '2.0';
  id: JsonRpcId;
  result: unknown;
}

export interface JsonRpcFailure {
  jsonrpc: '2.0';
  id: JsonRpcId;
  error: JsonRpcErrorObject;
}

export type JsonRpcResponse = JsonRpcSuccess | JsonRpcFailure;

export type JsonValue = string | number | boolean | null | JsonValue[] | { [key: string]: JsonValue };

/**
 * Thrown anywhere in the request pipeline to produce a clean -32000 response.
 * `data` must be JSON-serialisable (no bigint) — it is sent to the client as-is.
 */
export class RpcError extends Error {
  override name = 'RpcError';
  constructor(
    message: string,
    readonly data?: { [key: string]: JsonValue },
    readonly code: number = PROXY_ERROR_CODE,
  ) {
    super(message);
  }
}

export function errorResponse(id: JsonRpcId, message: string, data?: unknown, code: number = PROXY_ERROR_CODE): JsonRpcFailure {
  const error: JsonRpcErrorObject = { code, message };
  if (data !== undefined) error.data = data;
  return { jsonrpc: '2.0', id, error };
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isValidId(value: unknown): value is JsonRpcId {
  return value === null || typeof value === 'string' || (typeof value === 'number' && Number.isFinite(value));
}

export type ParseResult = { ok: true; request: JsonRpcRequest } | { ok: false; response: JsonRpcFailure };

/** Validates one JSON-RPC 2.0 request object. */
export function parseRequest(raw: unknown): ParseResult {
  if (!isRecord(raw)) {
    return { ok: false, response: errorResponse(null, 'Invalid request: expected a JSON-RPC object') };
  }

  // Echo the caller's id whenever it is usable so errors can be matched to requests.
  const id: JsonRpcId = isValidId(raw.id) ? raw.id : null;

  if (raw.id !== undefined && !isValidId(raw.id)) {
    return { ok: false, response: errorResponse(null, 'Invalid request: id must be a string, number or null') };
  }
  if (raw.jsonrpc !== '2.0') {
    return { ok: false, response: errorResponse(id, 'Invalid request: jsonrpc must be "2.0"') };
  }
  if (typeof raw.method !== 'string' || raw.method.length === 0 || raw.method.length > 128) {
    return { ok: false, response: errorResponse(id, 'Invalid request: method must be a non-empty string') };
  }
  if (raw.params !== undefined && !Array.isArray(raw.params) && !isRecord(raw.params)) {
    return { ok: false, response: errorResponse(id, 'Invalid request: params must be an array or object') };
  }

  const request: JsonRpcRequest = { jsonrpc: '2.0', id, method: raw.method };
  if (raw.params !== undefined) request.params = raw.params;
  return { ok: true, request };
}

export function isJsonRpcResponse(value: unknown): value is JsonRpcResponse {
  if (!isRecord(value) || value.jsonrpc !== '2.0') return false;
  if ('result' in value) return true;
  return isRecord(value.error) && typeof value.error.code === 'number' && typeof value.error.message === 'string';
}
