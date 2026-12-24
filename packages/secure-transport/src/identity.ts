import {
  assertContext,
  assertExactKeys,
  assertRole,
  assertVersionAndSuite,
  encodeFields,
  fromB64,
  fromUtf8,
  PROTOCOL_VERSION,
  type Role,
  SUITE_ID,
  toB64,
  utf8,
} from './encoding.js';
import { SecureTransportError } from './errors.js';
import { requireInitialized } from './sodium.js';

export interface Identity {
  /** Ed25519 public key, 32 bytes. */
  readonly publicKey: Uint8Array;
  /** libsodium Ed25519 secret key, 64 bytes. Never log or transmit this. */
  readonly privateKey: Uint8Array;
  readonly fingerprint: string;
}

export function createIdentity(): Identity {
  const s = requireInitialized();
  const { publicKey, privateKey } = s.crypto_sign_keypair();
  return {
    publicKey,
    privateKey,
    fingerprint: fingerprintForPublicKey(publicKey),
  };
}

/** Restore an identity from its 64-byte libsodium secret key. */
export function importIdentity(privateKey: Uint8Array): Identity {
  requireInitialized();
  if (privateKey.length !== 64) {
    throw new SecureTransportError(
      'invalid-encoding',
      `identity private key must be 64 bytes, got ${privateKey.length}`,
    );
  }
  const copy = new Uint8Array(privateKey);
  // libsodium secret keys are seed || publicKey; the public half must be the
  // key that actually verifies signatures from the secret half.
  const publicKey = copy.slice(32);
  const s = requireInitialized();
  const probe = utf8('ponta-secure-transport/identity-import-probe/v1');
  const signature = s.crypto_sign_detached(probe, copy);
  if (!s.crypto_sign_verify_detached(signature, probe, publicKey)) {
    s.memzero(copy);
    throw new SecureTransportError(
      'invalid-encoding',
      'identity private key does not match its embedded public key',
    );
  }
  return {
    publicKey,
    privateKey: copy,
    fingerprint: fingerprintForPublicKey(publicKey),
  };
}

export function exportIdentityPrivateKey(identity: Identity): Uint8Array {
  return new Uint8Array(identity.privateKey);
}

/** Zero the private key material held by this identity object. */
export function disposeIdentity(identity: Identity): void {
  requireInitialized().memzero(identity.privateKey);
}

/**
 * Human-comparable fingerprint: BLAKE2b-256 over a domain-separated public key,
 * hex in groups of four. This is what a human compares out of band.
 */
export function fingerprintForPublicKey(publicKey: Uint8Array): string {
  const s = requireInitialized();
  if (publicKey.length !== 32) {
    throw new SecureTransportError(
      'invalid-encoding',
      `identity public key must be 32 bytes, got ${publicKey.length}`,
    );
  }
  const hash = s.crypto_generichash(
    32,
    encodeFields([utf8('ponta-secure-transport/fingerprint/v1'), publicKey]),
    null,
  );
  const hex = [...hash].map((b) => b.toString(16).padStart(2, '0')).join('');
  return (hex.toUpperCase().match(/.{4}/g) as string[]).join('-');
}

export interface PairingPayload {
  v: number;
  suite: string;
  role: Role;
  /** Channel/context binding the pairing is intended for. */
  context: string;
  identityPublicKey: string;
  fingerprint: string;
}

export function createPairingPayload(
  identity: Identity,
  role: Role,
  context: string,
): PairingPayload {
  assertRole(role);
  assertContext(context);
  return {
    v: PROTOCOL_VERSION,
    suite: SUITE_ID,
    role,
    context,
    identityPublicKey: toB64(identity.publicKey),
    fingerprint: identity.fingerprint,
  };
}

const PAIRING_PREFIX = 'ponta-pair:v1:';

/**
 * Compact single-string form suitable for a QR code. Contains no secret.
 * Short keys keep the QR small; the fingerprint is deliberately not carried
 * in the QR (it is derived from the key, and the human confirms the derived
 * fingerprint against the other device out of band — a fingerprint inside
 * the QR would only ever agree with the QR's own key).
 */
export function encodePairingPayload(payload: PairingPayload): string {
  const compact = {
    v: payload.v,
    // 1 is the one supported suite; anything else is preserved verbatim so
    // decoding rejects it instead of silently upgrading it.
    s: payload.suite === SUITE_ID ? 1 : payload.suite,
    r: payload.role,
    c: payload.context,
    k: payload.identityPublicKey,
  };
  return PAIRING_PREFIX + toB64(utf8(JSON.stringify(compact)));
}

export function decodePairingPayload(encoded: string): PairingPayload {
  if (typeof encoded !== 'string' || !encoded.startsWith(PAIRING_PREFIX)) {
    throw new SecureTransportError(
      'invalid-message',
      'pairing payload must start with ponta-pair:v1:',
    );
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(
      fromUtf8(
        fromB64(encoded.slice(PAIRING_PREFIX.length), null, 'pairing payload'),
      ),
    );
  } catch (error) {
    if (error instanceof SecureTransportError) throw error;
    throw new SecureTransportError(
      'invalid-message',
      'pairing payload is not valid JSON',
    );
  }
  assertExactKeys(parsed, ['v', 's', 'r', 'c', 'k'], 'pairing payload');
  const publicKey = fromB64(parsed.k, 32, 'identityPublicKey');
  return validatePairingPayload({
    v: parsed.v,
    suite: parsed.s === 1 ? SUITE_ID : parsed.s,
    role: parsed.r,
    context: parsed.c,
    identityPublicKey: parsed.k,
    fingerprint: fingerprintForPublicKey(publicKey),
  });
}

export function validatePairingPayload(value: unknown): PairingPayload {
  assertExactKeys(
    value,
    ['v', 'suite', 'role', 'context', 'identityPublicKey', 'fingerprint'],
    'pairing payload',
  );
  assertVersionAndSuite(value, 'pairing payload');
  assertRole(value.role);
  assertContext(value.context);
  const publicKey = fromB64(value.identityPublicKey, 32, 'identityPublicKey');
  if (typeof value.fingerprint !== 'string') {
    throw new SecureTransportError(
      'invalid-message',
      'fingerprint must be a string',
    );
  }
  const expected = fingerprintForPublicKey(publicKey);
  if (value.fingerprint !== expected) {
    throw new SecureTransportError(
      'fingerprint-mismatch',
      'pairing payload fingerprint does not match its identity public key',
    );
  }
  return {
    v: PROTOCOL_VERSION,
    suite: SUITE_ID,
    role: value.role,
    context: value.context,
    identityPublicKey: value.identityPublicKey as string,
    fingerprint: value.fingerprint,
  };
}
