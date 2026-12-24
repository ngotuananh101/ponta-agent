import { SecureTransportError } from './errors.js';
import { requireInitialized } from './sodium.js';

export const PROTOCOL_VERSION = 1;
/**
 * The one and only suite. There is deliberately no negotiation and no
 * fallback: a peer naming anything else is rejected (downgrade protection).
 */
export const SUITE_ID =
  'ponta-secure-v1:ed25519+x25519+blake2b256+hkdf-sha256+xchacha20-poly1305';
export const MAX_PLAINTEXT_BYTES = 1024 * 1024;

export type Role = 'web' | 'agent';

export function otherRole(role: Role): Role {
  return role === 'web' ? 'agent' : 'web';
}

export function assertRole(value: unknown): asserts value is Role {
  if (value !== 'web' && value !== 'agent') {
    // Never echo the peer-controlled value: it can be arbitrarily long and
    // may carry sensitive material into logs (M6).
    throw new SecureTransportError('invalid-role', 'invalid role');
  }
}

const encoder = new TextEncoder();
const decoder = new TextDecoder('utf-8', { fatal: true });

export function utf8(text: string): Uint8Array {
  return encoder.encode(text);
}

export function fromUtf8(bytes: Uint8Array): string {
  return decoder.decode(bytes);
}

export function toB64(bytes: Uint8Array): string {
  const s = requireInitialized();
  return s.to_base64(bytes, s.base64_variants.URLSAFE_NO_PADDING);
}

/** Strict base64url (no padding, canonical) decode with an expected length. */
export function fromB64(
  value: unknown,
  expectedLength: number | null,
  field: string,
): Uint8Array {
  if (typeof value !== 'string' || value.length === 0) {
    throw new SecureTransportError(
      'invalid-encoding',
      `${field} must be base64url`,
    );
  }
  const s = requireInitialized();
  let bytes: Uint8Array;
  try {
    bytes = s.from_base64(value, s.base64_variants.URLSAFE_NO_PADDING);
  } catch {
    throw new SecureTransportError(
      'invalid-encoding',
      `${field} is not base64url`,
    );
  }
  if (toB64(bytes) !== value) {
    throw new SecureTransportError(
      'invalid-encoding',
      `${field} is not canonical base64url`,
    );
  }
  if (expectedLength !== null && bytes.length !== expectedLength) {
    throw new SecureTransportError(
      'invalid-encoding',
      `${field} must be ${expectedLength} bytes, got ${bytes.length}`,
    );
  }
  return bytes;
}

/**
 * Canonical field encoding for transcripts and AAD: every field is
 * length-prefixed (u32 big-endian) so field boundaries can never be
 * ambiguous, and the first field is always a domain-separation string.
 */
export function encodeFields(fields: readonly Uint8Array[]): Uint8Array {
  let total = 0;
  for (const field of fields) total += 4 + field.length;
  const out = new Uint8Array(total);
  const view = new DataView(out.buffer);
  let offset = 0;
  for (const field of fields) {
    view.setUint32(offset, field.length, false);
    offset += 4;
    out.set(field, offset);
    offset += field.length;
  }
  return out;
}

export function u64be(value: number): Uint8Array {
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, BigInt(value), false);
  return out;
}

export function assertExactKeys(
  value: unknown,
  keys: readonly string[],
  what: string,
): asserts value is Record<string, unknown> {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    throw new SecureTransportError(
      'invalid-message',
      `${what} must be an object`,
    );
  }
  const actual = Object.keys(value).sort();
  const expected = [...keys].sort();
  if (
    actual.length !== expected.length ||
    actual.some((k, i) => k !== expected[i])
  ) {
    throw new SecureTransportError(
      'invalid-message',
      `${what} has unexpected fields`,
    );
  }
}

export function assertVersionAndSuite(
  msg: Record<string, unknown>,
  what: string,
): void {
  if (msg.v !== PROTOCOL_VERSION) {
    throw new SecureTransportError(
      'unsupported-version',
      `${what} version is not supported (expected ${PROTOCOL_VERSION})`,
    );
  }
  if (msg.suite !== SUITE_ID) {
    throw new SecureTransportError(
      'unsupported-suite',
      `${what} suite is not supported; no fallback exists`,
    );
  }
}

export function assertContext(value: unknown): asserts value is string {
  if (typeof value !== 'string' || value.length === 0 || value.length > 256) {
    throw new SecureTransportError(
      'invalid-context',
      'context must be a non-empty string of at most 256 characters',
    );
  }
}
