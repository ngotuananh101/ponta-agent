export type VaultErrorCode =
  | 'vault-exists'
  | 'vault-missing'
  | 'vault-corrupt'
  | 'unlock-failed'
  | 'locked'
  | 'mode-mismatch'
  | 'kdf-too-weak'
  | 'kdf-out-of-memory'
  | 'keyring-missing'
  | 'keyring-locked'
  | 'keyring-denied'
  | 'keyring-unavailable'
  | 'keyring-generic'
  | 'secret-file-missing'
  | 'secret-file-unreadable'
  | 'secret-file-invalid'
  | 'secret-file-permissions'
  | 'secret-file-symlink'
  | 'secret-file-owner'
  | 'migration-same-mode'
  | 'remote-unlock-forbidden'
  | 'reset-confirmation-required'
  | 'write-failed'
  | 'rollback-failed'
  | 'vault-busy'
  | 'vault-unreadable'
  | 'backup-missing'
  | 'backup-invalid'
  | 'backup-restore-confirmation-required'
  | 'invalid-input';

/**
 * Lỗi vault với message đã lọc: không bao giờ chứa secret, password,
 * nội dung file hay message gốc từ backend (keyring/OS).
 */
export class VaultError extends Error {
  readonly code: VaultErrorCode;
  constructor(code: VaultErrorCode, message: string) {
    super(message);
    this.name = 'VaultError';
    this.code = code;
  }
}
