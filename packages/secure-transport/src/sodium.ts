import sodiumDefault from 'libsodium-wrappers';

/**
 * Minimal local typing for the libsodium-wrappers (standard build) surface
 * this package uses. libsodium-wrappers 0.9.0 ships its own types, but the
 * default export is populated only after `ready` resolves; a narrow local
 * interface keeps the used surface explicit and auditable instead of
 * depending on the full generated declaration file.
 */
export interface Sodium {
  ready: Promise<void>;
  base64_variants: { URLSAFE_NO_PADDING: number };
  to_base64(input: Uint8Array, variant: number): string;
  from_base64(input: string, variant: number): Uint8Array;
  memzero(bytes: Uint8Array): void;
  memcmp(a: Uint8Array, b: Uint8Array): boolean;
  is_zero(bytes: Uint8Array): boolean;
  randombytes_buf(length: number): Uint8Array;
  // Note: the standard (non-sumo) build has no crypto_hash_sha256, so
  // transcript/fingerprint hashing uses BLAKE2b-256 via crypto_generichash.
  // HKDF-SHA256 below is present in the standard build.
  crypto_generichash(
    hashLength: number,
    message: Uint8Array,
    key: Uint8Array | null,
  ): Uint8Array;
  crypto_sign_keypair(): { publicKey: Uint8Array; privateKey: Uint8Array };
  crypto_sign_detached(message: Uint8Array, privateKey: Uint8Array): Uint8Array;
  crypto_sign_verify_detached(
    signature: Uint8Array,
    message: Uint8Array,
    publicKey: Uint8Array,
  ): boolean;
  crypto_kx_keypair(): { publicKey: Uint8Array; privateKey: Uint8Array };
  crypto_scalarmult(privateKey: Uint8Array, publicKey: Uint8Array): Uint8Array;
  crypto_kdf_hkdf_sha256_extract(salt: Uint8Array, ikm: Uint8Array): Uint8Array;
  crypto_kdf_hkdf_sha256_expand(
    outLength: number,
    info: string,
    prk: Uint8Array,
  ): Uint8Array;
  crypto_aead_xchacha20poly1305_ietf_encrypt(
    message: Uint8Array,
    additionalData: Uint8Array,
    secretNonce: null,
    publicNonce: Uint8Array,
    key: Uint8Array,
  ): Uint8Array;
  crypto_aead_xchacha20poly1305_ietf_decrypt(
    secretNonce: null,
    ciphertext: Uint8Array,
    additionalData: Uint8Array,
    publicNonce: Uint8Array,
    key: Uint8Array,
  ): Uint8Array;
}

export const sodium = sodiumDefault as unknown as Sodium;

let initialized = false;

/** Must resolve before any synchronous operation in this package. */
export async function initSecureTransport(): Promise<void> {
  await sodium.ready;
  initialized = true;
}

export function requireInitialized(): Sodium {
  if (!initialized) {
    throw new Error(
      'secure-transport is not initialized: await initSecureTransport() first',
    );
  }
  return sodium;
}
