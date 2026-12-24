export type VaultMode = 'keyring' | 'passphrase' | 'secret-file';

export interface KdfParams {
  opsLimit: number;
  memLimit: number;
}

/** Argon2id production mặc định: ops=2, mem=64 MiB. Không tự giảm khi thiếu RAM. */
export const DEFAULT_KDF_PARAMS: KdfParams = {
  opsLimit: 2,
  memLimit: 64 * 1024 * 1024,
};

/**
 * Credential mở/tạo vault. Passphrase chỉ đi qua Uint8Array trong process
 * (vault sẽ memzero buffer sau khi dùng — caller không dùng lại buffer đó).
 * Không nhận passphrase/secret qua argv, Web, API, Pusher hay DB.
 * Secret-file chỉ truyền đường dẫn; secret nằm trong file do chủ máy cấp.
 */
export type Credential =
  | { mode: 'keyring' }
  | { mode: 'passphrase'; password: Uint8Array }
  | { mode: 'secret-file'; secretFilePath?: string };

export interface VaultStatus {
  exists: boolean;
  locked: boolean;
  mode?: VaultMode;
  version?: number;
  /** File chính tồn tại nhưng không parse/validate được (không tự khôi phục). */
  corrupt: boolean;
  /** Có file .bak bên cạnh; chỉ khôi phục qua API explicit có xác nhận. */
  backupAvailable: boolean;
}

export interface VaultPayloadExtras {
  gatewayKeys?: Record<string, string>;
  longTermToken?: string | null;
}

export type VaultStage =
  | 'before-backup'
  | 'after-backup'
  | 'before-rollback'
  | 'before-rename'
  | 'after-rename'
  | 'before-verify'
  | 'after-verify';

/** Hook tiêm lỗi để test gián đoạn ghi/migration. Production không đặt. */
export type VaultHooks = (stage: VaultStage) => void | Promise<void>;
