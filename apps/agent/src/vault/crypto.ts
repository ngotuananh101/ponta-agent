import sodium from 'libsodium-wrappers-sumo';
import { VaultError } from './errors.js';
import type { KdfParams } from './types.js';

let ready: Promise<void> | null = null;

export async function initSodium(): Promise<typeof sodium> {
  if (!ready) ready = sodium.ready;
  await ready;
  return sodium;
}

/** CSPRNG của libsodium (randombytes_buf). */
export function randomBytes(length: number): Uint8Array {
  return sodium.randombytes_buf(length);
}

/**
 * Xóa buffer trong giới hạn JS: chỉ áp dụng cho Uint8Array ta sở hữu.
 * String bất biến của JS không xóa được — code tránh tạo string từ secret
 * trừ khi payload JSON bắt buộc, và không giữ chúng lâu.
 */
export function memzero(bytes: Uint8Array | null | undefined): void {
  if (bytes && bytes.length > 0) sodium.memzero(bytes);
}

export interface AeadBox {
  alg: 'xchacha20-poly1305-ietf';
  nonce: string;
  ciphertext: string;
}

export function aeadEncrypt(
  key: Uint8Array,
  plaintext: Uint8Array,
  aad: Uint8Array,
): AeadBox {
  const nonce = randomBytes(
    sodium.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES,
  );
  const ciphertext = sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(
    plaintext,
    aad,
    null,
    nonce,
    key,
  );
  return {
    alg: 'xchacha20-poly1305-ietf',
    nonce: Buffer.from(nonce).toString('base64'),
    ciphertext: Buffer.from(ciphertext).toString('base64'),
  };
}

export function aeadDecrypt(
  key: Uint8Array,
  box: AeadBox,
  aad: Uint8Array,
): Uint8Array {
  if (box.alg !== 'xchacha20-poly1305-ietf') {
    throw new VaultError('vault-corrupt', 'Thuật toán AEAD không được hỗ trợ.');
  }
  const nonce = Buffer.from(box.nonce, 'base64');
  const ciphertext = Buffer.from(box.ciphertext, 'base64');
  if (
    nonce.toString('base64') !== box.nonce ||
    ciphertext.toString('base64') !== box.ciphertext ||
    nonce.length !== sodium.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES ||
    ciphertext.length < sodium.crypto_aead_xchacha20poly1305_ietf_ABYTES
  ) {
    throw new VaultError(
      'vault-corrupt',
      'Nonce/ciphertext vault không hợp lệ.',
    );
  }
  try {
    return sodium.crypto_aead_xchacha20poly1305_ietf_decrypt(
      null,
      ciphertext,
      aad,
      nonce,
      key,
    );
  } catch {
    throw new VaultError(
      'unlock-failed',
      'Không mở được vault: credential sai hoặc dữ liệu đã bị sửa.',
    );
  }
}

/**
 * Argon2id qua crypto_pwhash (sumo). Không tự giảm params khi thiếu RAM:
 * lỗi được báo rõ để chủ máy quyết định, không hạ độ khó âm thầm.
 */
export function deriveKekFromPassphrase(
  password: Uint8Array,
  salt: Uint8Array,
  params: KdfParams,
): Uint8Array {
  if (salt.length !== 16) {
    // Salt sai độ dài là envelope hỏng, không phải thiếu RAM.
    throw new VaultError('vault-corrupt', 'Salt KDF phải đúng 16 byte.');
  }
  try {
    return sodium.crypto_pwhash(
      32,
      password,
      salt,
      params.opsLimit,
      params.memLimit,
      sodium.crypto_pwhash_ALG_ARGON2ID13,
    );
  } catch {
    throw new VaultError(
      'kdf-out-of-memory',
      `Argon2id không chạy được với ops=${params.opsLimit}, mem=${params.memLimit} byte ` +
        '(thiếu RAM hoặc params ngoài giới hạn). Params không bị tự giảm.',
    );
  }
}

export interface IdentityKeypair {
  publicKey: Uint8Array;
  secretKey: Uint8Array;
}

/** Danh tính Ed25519 tạo cục bộ bằng libsodium sumo. */
export function createIdentity(): IdentityKeypair {
  const pair = sodium.crypto_sign_keypair();
  return { publicKey: pair.publicKey, secretKey: pair.privateKey };
}

export function signDetached(
  secretKey: Uint8Array,
  message: Uint8Array,
): Uint8Array {
  return sodium.crypto_sign_detached(message, secretKey);
}
