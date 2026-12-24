export { VaultError, type VaultErrorCode } from './vault/errors.js';
export {
  classifyKeyringError,
  KEYRING_SERVICE,
  type KeyringAdapter,
  type KeyringEntryFactory,
  type KeyringEntryLike,
  type KeyringErrorCategory,
  type KeyringProbeResult,
  RealKeyringAdapter,
} from './vault/keyring.js';
export {
  parseSecretFileBytes,
  readSecretFileKey,
  resolveSecretFilePath,
  type SecretFileOptions,
} from './vault/secret-file.js';
export {
  type Credential,
  DEFAULT_KDF_PARAMS,
  type KdfParams,
  type VaultHooks,
  type VaultMode,
  type VaultPayloadExtras,
  type VaultStage,
  type VaultStatus,
} from './vault/types.js';
export {
  AgentVault,
  type AgentVaultOptions,
  defaultVaultPath,
  type MigrationResult,
  VaultSession,
} from './vault/vault.js';
