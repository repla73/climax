import { IngressError } from './errors.js';

const MAX_DEPTH = 32;
const MAX_NODES = 16_384;

function validUnicode(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const unit = value.charCodeAt(i);
    if (unit >= 0xd800 && unit <= 0xdbff) {
      const next = value.charCodeAt(i + 1);
      if (!(next >= 0xdc00 && next <= 0xdfff)) return false;
      i += 1;
    } else if (unit >= 0xdc00 && unit <= 0xdfff) {
      return false;
    }
  }
  return true;
}

class StrictJsonParser {
  readonly #text: string;
  #offset = 0;
  #nodes = 0;

  constructor(text: string, readonly numbers: 'canonical' | 'read' | 'localapi' = 'canonical') {
    this.#text = text;
  }

  parse(): unknown {
    this.#skipWhitespace();
    const value = this.#parseValue(0);
    this.#skipWhitespace();
    if (this.#offset !== this.#text.length) this.#invalid('trailing JSON data');
    return value;
  }

  #parseValue(depth: number): unknown {
    if (depth > MAX_DEPTH) this.#invalid('JSON nesting limit exceeded', 'bounds_exceeded');
    this.#nodes += 1;
    if (this.#nodes > MAX_NODES) this.#invalid('JSON node limit exceeded', 'bounds_exceeded');
    if (/^(NaN|Infinity|-Infinity)/.test(this.#text.slice(this.#offset))) this.#invalid('forbidden number', 'number_forbidden');
    const token = this.#text[this.#offset];
    if (token === '"') return this.#parseString();
    if (token === '{') return this.#parseObject(depth + 1);
    if (token === '[') return this.#parseArray(depth + 1);
    if (token === 't') return this.#literal('true', true);
    if (token === 'f') return this.#literal('false', false);
    if (token === 'n') return this.#literal('null', null);
    if (token === '-' || (token !== undefined && token >= '0' && token <= '9')) return this.#parseNumber();
    if (/^(NaN|Infinity|-Infinity)/.test(this.#text.slice(this.#offset))) this.#invalid('forbidden number', 'number_forbidden');
    this.#invalid('unexpected JSON token');
  }

  #parseObject(depth: number): Record<string, unknown> {
    this.#offset += 1;
    this.#skipWhitespace();
    const result: Record<string, unknown> = Object.create(null) as Record<string, unknown>;
    const keys = new Set<string>();
    if (this.#text[this.#offset] === '}') {
      this.#offset += 1;
      return result;
    }
    while (true) {
      if (this.#text[this.#offset] !== '"') this.#invalid('object key must be a string');
      const key = this.#parseString();
      if (keys.has(key)) this.#invalid('duplicate JSON key', 'duplicate_key');
      keys.add(key);
      this.#skipWhitespace();
      if (this.#text[this.#offset] !== ':') this.#invalid('missing object colon');
      this.#offset += 1;
      this.#skipWhitespace();
      Object.defineProperty(result, key, {
        configurable: false,
        enumerable: true,
        writable: false,
        value: this.#parseValue(depth),
      });
      this.#skipWhitespace();
      const token = this.#text[this.#offset];
      if (token === '}') {
        this.#offset += 1;
        return result;
      }
      if (token !== ',') this.#invalid('missing object comma');
      this.#offset += 1;
      this.#skipWhitespace();
    }
  }

  #parseArray(depth: number): readonly unknown[] {
    this.#offset += 1;
    this.#skipWhitespace();
    const result: unknown[] = [];
    if (this.#text[this.#offset] === ']') {
      this.#offset += 1;
      return Object.freeze(result);
    }
    while (true) {
      result.push(this.#parseValue(depth));
      this.#skipWhitespace();
      const token = this.#text[this.#offset];
      if (token === ']') {
        this.#offset += 1;
        return Object.freeze(result);
      }
      if (token !== ',') this.#invalid('missing array comma');
      this.#offset += 1;
      this.#skipWhitespace();
    }
  }

  #parseString(): string {
    const start = this.#offset;
    this.#offset += 1;
    let escaped = false;
    while (this.#offset < this.#text.length) {
      const unit = this.#text.charCodeAt(this.#offset);
      const token = this.#text[this.#offset];
      if (!escaped && token === '"') {
        this.#offset += 1;
        const raw = this.#text.slice(start, this.#offset);
        let value: unknown;
        try {
          value = JSON.parse(raw) as unknown;
        } catch {
          this.#invalid('invalid JSON string escape');
        }
        if (typeof value !== 'string' || !validUnicode(value)) this.#invalid('invalid Unicode string', 'unicode_invalid');
        return value;
      }
      if (!escaped && unit < 0x20) this.#invalid('unescaped control character');
      if (!escaped && token === '\\') escaped = true;
      else escaped = false;
      this.#offset += 1;
    }
    this.#invalid('unterminated JSON string');
  }

  #parseNumber(): number | bigint {
    const match = /^-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/.exec(this.#text.slice(this.#offset));
    if (match === null) this.#invalid('invalid JSON number');
    const token = match[0];
    this.#offset += token.length;
    // LocalAPI is external JSON. Compare integer tokens before any lossy
    // conversion to Number. No bigint crosses the CLImax wire boundary.
    if (this.numbers === 'localapi') {
      if (token.length > 20 || token === '-0' || /[.eE]/.test(token)) this.#invalid('invalid LocalAPI integer', 'number_forbidden');
      const integer = BigInt(token);
      if (integer < -9223372036854775808n || integer > 9223372036854775807n) this.#invalid('LocalAPI integer overflow', 'number_forbidden');
      return integer;
    }
    const value = Number(token);
    if (!Number.isSafeInteger(value) || (this.numbers === 'canonical' && (/[.eE]/.test(token) || Object.is(value, -0)))) {
      this.#invalid(this.numbers === 'canonical' ? 'JSON numbers must be canonical integers' : 'JSON numbers must be safe integers', 'number_forbidden');
    }
    return value;
  }

  #literal<T>(token: string, value: T): T {
    if (this.#text.slice(this.#offset, this.#offset + token.length) !== token) this.#invalid(`invalid ${token} literal`);
    this.#offset += token.length;
    return value;
  }

  #skipWhitespace(): void {
    while (true) {
      const token = this.#text[this.#offset];
      if (token !== ' ' && token !== '\n' && token !== '\r' && token !== '\t') return;
      this.#offset += 1;
    }
  }

  #invalid(message: string, code = 'json_invalid'): never {
    throw new IngressError(code, `${message} at byte ${this.#offset}`);
  }
}

export function decodeUtf8Strict(bytes: Uint8Array): string {
  try {
    return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch {
    throw new IngressError('unicode_invalid', 'input is not valid UTF-8');
  }
}

export function parseJsonStrict(text: string): unknown {
  if (Buffer.byteLength(text) > 1048576) throw new IngressError('bounds_exceeded');
  return new StrictJsonParser(text).parse();
}

export function parseJsonBytesStrict(bytes: Uint8Array): unknown {
  return parseJsonStrict(decodeUtf8Strict(bytes));
}

/**
 * Ordinary read-projection JSON with safe integer values. Duplicate keys,
 * Unicode, depth/node and byte bounds remain strict. Unlike canonical ingress
 * bytes, a native read does not require an integer's particular token spelling.
 * Canonical request/evidence callers must keep using parseJsonBytesStrict.
 */
export function parseReadJsonBytes(bytes: Uint8Array): unknown {
  if (bytes.byteLength > 1048576) throw new IngressError('bounds_exceeded');
  return new StrictJsonParser(decodeUtf8Strict(bytes), 'read').parse();
}

export function parseLocalApiJsonBytes(bytes: Uint8Array): unknown {
  if (bytes.byteLength > 16_384) throw new IngressError('bounds_exceeded');
  return new StrictJsonParser(decodeUtf8Strict(bytes), 'localapi').parse();
}

export function asJsonObject(value: unknown, label: string): Record<string, unknown> {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) {
    throw new IngressError('json_invalid', `${label} must be a JSON object`);
  }
  return value as Record<string, unknown>;
}
