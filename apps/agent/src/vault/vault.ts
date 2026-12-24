import { createHash, randomUUID } from 'node:crypto';
import {
  link,
  mkdir,
  open,
  readFile,
  rename,
  stat,
  unlink,
} from 'node:fs/promises';
import { homedir } from 'node:os';
import { dirname, join } from 'node:path';
import {
  type AeadBox,
  aeadDecrypt,
  aeadEncrypt,
  createIdentity,
  deriveKekFromPassphrase,
  initSodium,
  memzero,
  randomBytes,
  signDetached,
} from './crypto.js';
import { VaultError } from './errors.js';
import {
  classifyKeyringError,
  KEYRING_SERVICE,
  type KeyringAdapter,
  keyringVaultError,
  RealKeyringAdapter,
} from './keyring.js';
import {
  readSecretFileKey,
  resolveSecretFilePath,
  type SecretFileOptions,
} from './secret-file.js';
import {
  type Credential,
  DEFAULT_KDF_PARAMS,
  type KdfParams,
  type VaultHooks,
  type VaultMode,
  type VaultPayloadExtras,
  type VaultStatus,
} from './types.js';

const FORMAT = 'ponta-agent-vault';
const BACKUP_FORMAT = 'ponta-agent-vault-backup';
/**
 * Envelope version 2 (prototype, không tương thích ngược v1): thêm
 * `generation` tăng mỗi lần ghi và gắn `createdAt` + `generation` vào AAD
 * của lớp wrap, `createdAt` vào AAD payload. Vault v1 của prototype phải
 * setup lại; không có đường migrate âm thầm.
 */
const VAULT_VERSION = 2;
const MAX_ENVELOPE_BYTES = 1024 * 1024;
const MAX_BACKUP_BYTES = 2 * 1024 * 1024;
const DEFAULT_LOCK_STALE_MS = 10 * 60 * 1000;
const UUID_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

interface KdfRecord {
  name: 'argon2id';
  version: 1;
  opsLimit: number;
  memLimit: number;
  salt: string;
}

interface Envelope {
  format: typeof FORMAT;
  version: number;
  vaultId: string;
  createdAt: string;
  generation: number;
  mode: VaultMode;
  kdf: KdfRecord | null;
  keyring: { service: string; account: string } | null;
  wrap: AeadBox;
  payload: AeadBox;
}

/**
 * Backup của đúng một lần ghi: bọc envelope trước đó kèm generation đích
 * và SHA-256 của raw envelope. Rollback/restore chỉ chấp nhận wrapper
 * khớp hash + vaultId + generation; backup trần của bản cũ bị từ chối.
 */
interface BackupWrapper {
  format: typeof BACKUP_FORMAT;
  version: typeof VAULT_VERSION;
  vaultId: string;
  generation: number;
  targetGeneration: number;
  sha256: string;
  envelopeRaw: string;
}

interface Payload {
  version: 1;
  identity: { publicKey: string; secretKey: string };
  gatewayKeys: Record<string, string>;
  longTermToken: string | null;
}

export interface AgentVaultOptions {
  path: string;
  keyring?: KeyringAdapter;
  env?: Record<string, string | undefined>;
  /** Chỉ đặt thấp hơn mặc định trong test, kèm allowWeakKdfForTests. */
  kdfParams?: KdfParams;
  allowWeakKdfForTests?: boolean;
  hooks?: VaultHooks;
  secretFileOptions?: SecretFileOptions;
  /** Tuổi tối thiểu để coi lockfile của pid đã chết là stale. Test tiêm 0. */
  lockStaleMs?: number;
}

export interface MigrationResult {
  from: VaultMode;
  to: VaultMode;
  warnings: string[];
}

export function defaultVaultPath(
  env: Record<string, string | undefined> = process.env,
  platform: NodeJS.Platform = process.platform,
): string {
  if (env.PONTA_VAULT_PATH) return env.PONTA_VAULT_PATH;
  if (platform === 'win32') {
    const appData = env.APPDATA ?? join(homedir(), 'AppData', 'Roaming');
    return join(appData, 'ponta-agent', 'vault.json');
  }
  const dataHome = env.XDG_DATA_HOME ?? join(homedir(), '.local', 'share');
  return join(dataHome, 'ponta-agent', 'vault.json');
}

function wrapAad(envelope: Omit<Envelope, 'wrap' | 'payload'>): Uint8Array {
  return new TextEncoder().encode(
    JSON.stringify({
      format: envelope.format,
      version: envelope.version,
      vaultId: envelope.vaultId,
      createdAt: envelope.createdAt,
      generation: envelope.generation,
      mode: envelope.mode,
      kdf: envelope.kdf,
      keyring: envelope.keyring,
      purpose: 'dek-wrap',
    }),
  );
}

function payloadAad(vaultId: string, createdAt: string): Uint8Array {
  // Payload box được giữ nguyên qua migrate/change-password nên AAD của nó
  // chỉ gắn các trường bất biến (vaultId, createdAt), không gắn generation.
  return new TextEncoder().encode(
    JSON.stringify({
      format: FORMAT,
      version: VAULT_VERSION,
      vaultId,
      createdAt,
      purpose: 'payload',
    }),
  );
}

function zeroCredential(credential: Credential): void {
  if (credential.mode === 'passphrase') memzero(credential.password);
}

function assertPasswordStrength(password: Uint8Array): void {
  if (password.length < 12) {
    throw new VaultError(
      'invalid-input',
      'Passphrase phải dài ít nhất 12 byte.',
    );
  }
}

function sha256Hex(content: string): string {
  return createHash('sha256').update(content, 'utf8').digest('hex');
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function hasExactKeys(value: Record<string, unknown>, keys: string[]): boolean {
  const actual = Object.keys(value).sort();
  const expected = [...keys].sort();
  return (
    actual.length === expected.length &&
    actual.every((key, index) => key === expected[index])
  );
}

function isCanonicalBase64OfLength(
  value: unknown,
  minLength: number,
  maxLength: number,
): value is string {
  if (typeof value !== 'string') return false;
  const decoded = Buffer.from(value, 'base64');
  return (
    decoded.length >= minLength &&
    decoded.length <= maxLength &&
    decoded.toString('base64') === value
  );
}

/** Phiên đã mở khóa; giữ DEK + identity trong RAM của process này. */
export class VaultSession {
  private dek: Uint8Array;
  private identitySecret: Uint8Array;
  private readonly identityPublic: Uint8Array;
  private gatewayKeys: Record<string, string>;
  private longTermToken: string | null;
  locked = false;

  constructor(dek: Uint8Array, payload: Payload) {
    this.dek = dek;
    this.identityPublic = Uint8Array.from(
      Buffer.from(payload.identity.publicKey, 'base64'),
    );
    this.identitySecret = Uint8Array.from(
      Buffer.from(payload.identity.secretKey, 'base64'),
    );
    this.gatewayKeys = { ...payload.gatewayKeys };
    this.longTermToken = payload.longTermToken;
  }

  private assertUnlocked(): void {
    if (this.locked) throw new VaultError('locked', 'Vault đang LOCKED.');
  }

  identityPublicKey(): Uint8Array {
    this.assertUnlocked();
    return new Uint8Array(this.identityPublic);
  }

  sign(message: Uint8Array): Uint8Array {
    this.assertUnlocked();
    return signDetached(this.identitySecret, message);
  }

  getGatewayKey(name: string): string | undefined {
    this.assertUnlocked();
    return this.gatewayKeys[name];
  }

  getLongTermToken(): string | null {
    this.assertUnlocked();
    return this.longTermToken;
  }

  lock(): void {
    if (this.locked) return;
    this.locked = true;
    memzero(this.dek);
    memzero(this.identitySecret);
    this.gatewayKeys = {};
    this.longTermToken = null;
  }
}

type InspectResult =
  | { kind: 'missing'; backupAvailable: boolean }
  | { kind: 'ok'; envelope: Envelope; raw: string; backupAvailable: boolean }
  | { kind: 'corrupt'; backupAvailable: boolean }
  | { kind: 'unreadable'; backupAvailable: boolean };

export class AgentVault {
  readonly path: string;
  private readonly keyring: KeyringAdapter;
  private readonly env: Record<string, string | undefined>;
  private readonly kdfParams: KdfParams;
  private readonly allowWeakKdfForTests: boolean;
  private readonly hooks?: VaultHooks;
  private readonly secretFileOptions?: SecretFileOptions;
  private readonly lockStaleMs: number;
  private session: VaultSession | null = null;

  constructor(options: AgentVaultOptions) {
    this.path = options.path;
    this.keyring = options.keyring ?? new RealKeyringAdapter();
    this.env = options.env ?? process.env;
    this.kdfParams = options.kdfParams ?? DEFAULT_KDF_PARAMS;
    this.allowWeakKdfForTests = options.allowWeakKdfForTests ?? false;
    this.hooks = options.hooks;
    this.secretFileOptions = options.secretFileOptions;
    this.lockStaleMs = options.lockStaleMs ?? DEFAULT_LOCK_STALE_MS;
  }

  get locked(): boolean {
    return this.session === null || this.session.locked;
  }

  /** Mọi lỗi từ adapter keyring đều được phân loại + lọc message tại đây. */
  private async keyringCall<T>(operation: () => Promise<T>): Promise<T> {
    try {
      return await operation();
    } catch (error) {
      if (error instanceof VaultError) throw error;
      throw keyringVaultError(classifyKeyringError(error));
    }
  }

  private get backupPath(): string {
    return `${this.path}.bak`;
  }

  private get lockPath(): string {
    return `${this.path}.lock`;
  }

  async status(): Promise<VaultStatus> {
    const inspected = await this.inspect();
    if (inspected.kind === 'ok') {
      return {
        exists: true,
        locked: this.locked,
        mode: inspected.envelope.mode,
        version: inspected.envelope.version,
        corrupt: false,
        backupAvailable: inspected.backupAvailable,
      };
    }
    return {
      exists: inspected.kind !== 'missing',
      locked: true,
      corrupt: inspected.kind === 'corrupt' || inspected.kind === 'unreadable',
      backupAvailable: inspected.backupAvailable,
    };
  }

  // ---- file lock liên tiến trình ----

  private async fsyncDir(dir: string): Promise<void> {
    try {
      const handle = await open(dir, 'r');
      try {
        await handle.sync();
      } finally {
        await handle.close();
      }
    } catch {
      // Một số filesystem/nền tảng (Windows) không cho fsync thư mục;
      // rename vẫn atomic trong cùng thư mục.
    }
  }

  private pidAlive(pid: number): boolean {
    if (pid === process.pid) return true;
    try {
      process.kill(pid, 0);
      return true;
    } catch (error) {
      // EPERM: tiến trình tồn tại nhưng thuộc user khác.
      return (error as NodeJS.ErrnoException).code === 'EPERM';
    }
  }

  /**
   * Lockfile O_EXCL cho mọi thao tác ghi (create/migrate/change-password/
   * restore). Lock của pid đang sống không bao giờ bị cướp. Lock stale
   * (pid đã chết, hoặc không parse được, và cũ hơn lockStaleMs) được thu
   * hồi bằng rename nguyên tử sang tên duy nhất rồi kiểm tra nội dung:
   * chỉ một tiến trình thắng rename, và nếu nội dung không khớp bản đã
   * đọc (lock mới vừa thay vào) thì trả lock về chỗ cũ bằng link O_EXCL
   * thay vì dùng nó. Thua cuộc đua thì báo vault-busy, không chờ vô hạn.
   */
  private async acquireLock(): Promise<() => Promise<void>> {
    const dir = dirname(this.path);
    await mkdir(dir, { recursive: true, mode: 0o700 });
    const token = randomUUID();
    const content = JSON.stringify({
      pid: process.pid,
      token,
      createdAt: new Date().toISOString(),
    });
    for (let attempt = 0; attempt < 4; attempt += 1) {
      try {
        const handle = await open(this.lockPath, 'wx', 0o600);
        try {
          await handle.writeFile(content);
          await handle.sync();
        } finally {
          await handle.close();
        }
        await this.fsyncDir(dir);
        return async () => {
          // Chỉ xóa lock của chính mình.
          const current = await readFile(this.lockPath, 'utf8').catch(
            () => null,
          );
          if (current === content) {
            await unlink(this.lockPath).catch(() => undefined);
            await this.fsyncDir(dir);
          }
        };
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== 'EEXIST') throw error;
      }
      const reclaimed = await this.reclaimStaleLock();
      if (!reclaimed) {
        throw new VaultError(
          'vault-busy',
          'Một tiến trình khác đang ghi vault (hoặc lockfile chưa đủ cũ để coi là stale). Thử lại sau; không tự cướp lock.',
        );
      }
    }
    throw new VaultError(
      'vault-busy',
      'Không giành được lock ghi vault sau nhiều lần thử. Thử lại sau.',
    );
  }

  private async reclaimStaleLock(): Promise<boolean> {
    let raw: string;
    let mtimeMs: number;
    try {
      const info = await stat(this.lockPath);
      mtimeMs = info.mtimeMs;
      if (info.size > 4096) return false;
      raw = await readFile(this.lockPath, 'utf8');
    } catch {
      return false;
    }
    let pid: number | null = null;
    try {
      const parsed: unknown = JSON.parse(raw);
      if (isRecord(parsed) && typeof parsed.pid === 'number') {
        pid = parsed.pid;
      }
    } catch {
      pid = null;
    }
    if (pid !== null && this.pidAlive(pid)) return false;
    if (Date.now() - mtimeMs < this.lockStaleMs) return false;
    const stalePath = `${this.lockPath}.stale-${randomUUID()}`;
    try {
      await rename(this.lockPath, stalePath);
    } catch {
      return false;
    }
    const moved = await readFile(stalePath, 'utf8').catch(() => null);
    if (moved !== raw) {
      // Lock đã bị thay bằng lock khác giữa lúc đọc và rename: trả lại
      // nguyên trạng nếu chỗ cũ còn trống, không dùng lock này.
      await link(stalePath, this.lockPath).catch(() => undefined);
      await unlink(stalePath).catch(() => undefined);
      return false;
    }
    await unlink(stalePath).catch(() => undefined);
    return true;
  }

  private async withLock<T>(operation: () => Promise<T>): Promise<T> {
    const release = await this.acquireLock();
    try {
      return await operation();
    } finally {
      await release();
    }
  }

  // ---- envelope IO: atomic write + backup/rollback ----

  private async writeAtomically(
    targetPath: string,
    content: string,
    options: {
      stageHooks?: boolean;
      onRenamed?: () => void;
    } = {},
  ): Promise<void> {
    const dir = dirname(targetPath);
    await mkdir(dir, { recursive: true, mode: 0o700 });
    const tempPath = join(dir, `.${randomUUID()}.tmp`);
    const handle = await open(tempPath, 'wx', 0o600);
    try {
      await handle.writeFile(content);
      await handle.sync();
    } finally {
      await handle.close();
    }
    try {
      if (options.stageHooks) await this.hooks?.('before-rename');
      await rename(tempPath, targetPath);
    } catch (error) {
      await unlink(tempPath).catch(() => undefined);
      throw error;
    }
    options.onRenamed?.();
    await this.fsyncDir(dir);
    if (options.stageHooks) await this.hooks?.('after-rename');
  }

  private parseEnvelope(raw: string): Envelope {
    const corrupt = () =>
      new VaultError(
        'vault-corrupt',
        'Envelope vault không đúng định dạng/version.',
      );
    let parsed: unknown;
    try {
      parsed = JSON.parse(raw);
    } catch {
      throw new VaultError(
        'vault-corrupt',
        'File vault không phải JSON hợp lệ.',
      );
    }
    if (!isRecord(parsed)) throw corrupt();
    if (
      !hasExactKeys(parsed, [
        'format',
        'version',
        'vaultId',
        'createdAt',
        'generation',
        'mode',
        'kdf',
        'keyring',
        'wrap',
        'payload',
      ]) ||
      parsed.format !== FORMAT ||
      parsed.version !== VAULT_VERSION ||
      typeof parsed.vaultId !== 'string' ||
      !UUID_RE.test(parsed.vaultId) ||
      typeof parsed.createdAt !== 'string' ||
      Number.isNaN(Date.parse(parsed.createdAt)) ||
      typeof parsed.generation !== 'number' ||
      !Number.isSafeInteger(parsed.generation) ||
      parsed.generation < 1 ||
      !['keyring', 'passphrase', 'secret-file'].includes(parsed.mode as string)
    ) {
      throw corrupt();
    }
    const mode = parsed.mode as VaultMode;
    const vaultId = parsed.vaultId;
    // Metadata theo mode phải khớp chặt; keyring service/account bị pin
    // cứng theo vaultId, envelope không được trỏ sang entry khác.
    if (mode === 'keyring') {
      if (parsed.kdf !== null || !isRecord(parsed.keyring)) throw corrupt();
      if (
        !hasExactKeys(parsed.keyring, ['service', 'account']) ||
        parsed.keyring.service !== KEYRING_SERVICE ||
        parsed.keyring.account !== `vault-${vaultId}`
      ) {
        throw corrupt();
      }
    } else if (parsed.keyring !== null) {
      throw corrupt();
    }
    if (mode === 'passphrase') {
      if (!isRecord(parsed.kdf)) throw corrupt();
      const kdf = parsed.kdf;
      if (
        !hasExactKeys(kdf, [
          'name',
          'version',
          'opsLimit',
          'memLimit',
          'salt',
        ]) ||
        kdf.name !== 'argon2id' ||
        kdf.version !== 1 ||
        typeof kdf.opsLimit !== 'number' ||
        !Number.isSafeInteger(kdf.opsLimit) ||
        kdf.opsLimit < 1 ||
        kdf.opsLimit > 10 ||
        typeof kdf.memLimit !== 'number' ||
        !Number.isSafeInteger(kdf.memLimit) ||
        kdf.memLimit < 8 * 1024 ||
        kdf.memLimit > 256 * 1024 * 1024 ||
        !isCanonicalBase64OfLength(kdf.salt, 16, 16)
      ) {
        throw corrupt();
      }
    } else if (parsed.kdf !== null) {
      throw corrupt();
    }
    for (const box of [parsed.wrap, parsed.payload]) {
      if (!isRecord(box)) throw corrupt();
      if (
        !hasExactKeys(box, ['alg', 'nonce', 'ciphertext']) ||
        box.alg !== 'xchacha20-poly1305-ietf' ||
        !isCanonicalBase64OfLength(box.nonce, 24, 24) ||
        !isCanonicalBase64OfLength(box.ciphertext, 17, MAX_ENVELOPE_BYTES)
      ) {
        throw corrupt();
      }
    }
    // Wrap chứa đúng DEK 32 byte + tag AEAD 16 byte.
    const wrap = parsed.wrap as Record<string, unknown>;
    if (!isCanonicalBase64OfLength(wrap.ciphertext, 48, 48)) throw corrupt();
    return parsed as unknown as Envelope;
  }

  private async readCapped(path: string, maxBytes: number): Promise<string> {
    const handle = await open(path, 'r');
    try {
      const info = await handle.stat();
      if (!info.isFile() || info.size > maxBytes) {
        throw new VaultError(
          'vault-corrupt',
          'File vault không phải file thường hoặc quá lớn.',
        );
      }
      const buffer = Buffer.alloc(maxBytes + 1);
      let offset = 0;
      while (offset < buffer.length) {
        const { bytesRead } = await handle.read(
          buffer,
          offset,
          buffer.length - offset,
          offset,
        );
        if (bytesRead === 0) break;
        offset += bytesRead;
      }
      if (offset > maxBytes) {
        throw new VaultError('vault-corrupt', 'File vault quá lớn.');
      }
      return buffer.subarray(0, offset).toString('utf8');
    } finally {
      await handle.close().catch(() => undefined);
    }
  }

  /**
   * Đọc trạng thái file chính. KHÔNG BAO GIỜ tự khôi phục từ backup: file
   * mất/hỏng/không đọc được đều báo rõ, backup chỉ dùng cho rollback của
   * chính lần ghi đang chạy hoặc restore explicit có xác nhận.
   */
  private async inspect(): Promise<InspectResult> {
    // Bất kỳ thứ gì tại đường dẫn .bak cũng chặn create/restore mù quáng,
    // kể cả khi nó không phải file backup hợp lệ.
    const backupAvailable = await stat(this.backupPath)
      .then(() => true)
      .catch(() => false);
    let raw: string;
    try {
      raw = await this.readCapped(this.path, MAX_ENVELOPE_BYTES);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === 'ENOENT') {
        return { kind: 'missing', backupAvailable };
      }
      if (error instanceof VaultError) {
        return { kind: 'corrupt', backupAvailable };
      }
      return { kind: 'unreadable', backupAvailable };
    }
    try {
      return {
        kind: 'ok',
        envelope: this.parseEnvelope(raw),
        raw,
        backupAvailable,
      };
    } catch {
      return { kind: 'corrupt', backupAvailable };
    }
  }

  private async loadEnvelope(): Promise<{ envelope: Envelope; raw: string }> {
    const inspected = await this.inspect();
    if (inspected.kind === 'ok') {
      return { envelope: inspected.envelope, raw: inspected.raw };
    }
    const backupHint = inspected.backupAvailable
      ? ' Có file backup bên cạnh nhưng không tự khôi phục; dùng restore explicit có xác nhận nếu chủ máy quyết định.'
      : '';
    if (inspected.kind === 'missing') {
      throw new VaultError(
        'vault-missing',
        `Chưa có vault. Chạy setup trước.${backupHint}`,
      );
    }
    if (inspected.kind === 'unreadable') {
      throw new VaultError(
        'vault-unreadable',
        `Không đọc được file vault. Vault vẫn LOCKED.${backupHint}`,
      );
    }
    throw new VaultError(
      'vault-corrupt',
      `File vault hỏng hoặc không đúng định dạng. Vault vẫn LOCKED; không tự khôi phục.${backupHint}`,
    );
  }

  private parseBackupWrapper(raw: string): {
    wrapper: BackupWrapper;
    envelope: Envelope;
  } {
    const invalid = () =>
      new VaultError(
        'backup-invalid',
        'File backup không hợp lệ (sai định dạng/hash/generation) nên bị từ chối; cả hai file được giữ nguyên.',
      );
    let parsed: unknown;
    try {
      parsed = JSON.parse(raw);
    } catch {
      throw invalid();
    }
    if (!isRecord(parsed)) throw invalid();
    if (
      !hasExactKeys(parsed, [
        'format',
        'version',
        'vaultId',
        'generation',
        'targetGeneration',
        'sha256',
        'envelopeRaw',
      ]) ||
      parsed.format !== BACKUP_FORMAT ||
      parsed.version !== VAULT_VERSION ||
      typeof parsed.vaultId !== 'string' ||
      !UUID_RE.test(parsed.vaultId) ||
      typeof parsed.generation !== 'number' ||
      !Number.isSafeInteger(parsed.generation) ||
      parsed.generation < 1 ||
      parsed.targetGeneration !== parsed.generation + 1 ||
      typeof parsed.sha256 !== 'string' ||
      typeof parsed.envelopeRaw !== 'string' ||
      sha256Hex(parsed.envelopeRaw) !== parsed.sha256
    ) {
      throw invalid();
    }
    let envelope: Envelope;
    try {
      envelope = this.parseEnvelope(parsed.envelopeRaw);
    } catch {
      throw invalid();
    }
    if (
      envelope.vaultId !== parsed.vaultId ||
      envelope.generation !== parsed.generation
    ) {
      throw invalid();
    }
    return { wrapper: parsed as unknown as BackupWrapper, envelope };
  }

  // ---- KEK theo mode ----

  private assertKdfAllowed(params: KdfParams): void {
    if (params.opsLimit < 1 || params.memLimit < 8 * 1024) {
      throw new VaultError(
        'invalid-input',
        'Params Argon2id ngoài giới hạn tối thiểu.',
      );
    }
    const weaker =
      params.opsLimit < DEFAULT_KDF_PARAMS.opsLimit ||
      params.memLimit < DEFAULT_KDF_PARAMS.memLimit;
    if (weaker && !this.allowWeakKdfForTests) {
      throw new VaultError(
        'kdf-too-weak',
        'Params Argon2id yếu hơn mặc định production (ops=2, mem=64MiB) bị từ chối ngoài test injection rõ ràng.',
      );
    }
  }

  /**
   * Chuẩn bị KEK cho envelope mới. Trả kèm metadata ghi vào envelope và
   * hàm dọn dẹp nếu ghi/verify thất bại (xóa keyring entry vừa tạo).
   */
  private async prepareKek(
    credential: Credential,
    vaultId: string,
  ): Promise<{
    kek: Uint8Array;
    kdf: KdfRecord | null;
    keyring: Envelope['keyring'];
    cleanup: () => Promise<void>;
  }> {
    if (credential.mode === 'keyring') {
      const kek = randomBytes(32);
      const account = `vault-${vaultId}`;
      try {
        await this.keyringCall(() =>
          this.keyring.set(KEYRING_SERVICE, account, kek),
        );
        const readBack = await this.keyringCall(() =>
          this.keyring.get(KEYRING_SERVICE, account),
        );
        const matches =
          readBack !== null &&
          readBack.length === kek.length &&
          readBack.every((byte, index) => byte === kek[index]);
        if (readBack) memzero(readBack);
        if (!matches) {
          throw new VaultError(
            'keyring-generic',
            'Keyring không đọc lại được KEK vừa ghi.',
          );
        }
      } catch (error) {
        memzero(kek);
        await this.keyring.delete(KEYRING_SERVICE, account).catch(() => false);
        throw error;
      }
      return {
        kek,
        kdf: null,
        keyring: { service: KEYRING_SERVICE, account },
        cleanup: async () => {
          await this.keyring
            .delete(KEYRING_SERVICE, account)
            .catch(() => false);
        },
      };
    }
    if (credential.mode === 'passphrase') {
      assertPasswordStrength(credential.password);
      this.assertKdfAllowed(this.kdfParams);
      const salt = randomBytes(16);
      const kek = deriveKekFromPassphrase(
        credential.password,
        salt,
        this.kdfParams,
      );
      return {
        kek,
        kdf: {
          name: 'argon2id',
          version: 1,
          opsLimit: this.kdfParams.opsLimit,
          memLimit: this.kdfParams.memLimit,
          salt: Buffer.from(salt).toString('base64'),
        },
        keyring: null,
        cleanup: async () => undefined,
      };
    }
    const secretPath = resolveSecretFilePath(
      credential.secretFilePath,
      this.env,
    );
    const kek = await readSecretFileKey(secretPath, {
      ...this.secretFileOptions,
      env: this.env,
    });
    return { kek, kdf: null, keyring: null, cleanup: async () => undefined };
  }

  private async kekForUnlock(
    envelope: Envelope,
    credential: Credential,
  ): Promise<Uint8Array> {
    if (credential.mode !== envelope.mode) {
      throw new VaultError(
        'mode-mismatch',
        `Vault đang ở mode ${envelope.mode}; credential ${credential.mode} không mở được và không có fallback.`,
      );
    }
    if (envelope.mode === 'keyring') {
      // Pin cứng service/account theo vaultId; không tin tham chiếu trong
      // envelope ngoài việc parseEnvelope đã kiểm tra khớp.
      const account = `vault-${envelope.vaultId}`;
      const kek = await this.keyringCall(() =>
        this.keyring.get(KEYRING_SERVICE, account),
      );
      if (kek === null) {
        throw new VaultError(
          'keyring-missing',
          'Không thấy KEK trong keyring. Vault vẫn LOCKED; không tự sinh KEK mới, không chuyển mode.',
        );
      }
      if (kek.length !== 32) {
        memzero(kek);
        throw new VaultError(
          'vault-corrupt',
          'KEK trong keyring không phải 256-bit.',
        );
      }
      return kek;
    }
    if (envelope.mode === 'passphrase' && credential.mode === 'passphrase') {
      const kdf = envelope.kdf;
      if (!kdf) {
        throw new VaultError('vault-corrupt', 'Metadata KDF không hợp lệ.');
      }
      // parseEnvelope đã chặn params/salt ngoài giới hạn an toàn; AAD ở
      // bước unwrap bắt mọi sửa đổi còn lại.
      const salt = Buffer.from(kdf.salt, 'base64');
      return deriveKekFromPassphrase(credential.password, salt, kdf);
    }
    if (credential.mode === 'secret-file') {
      const secretPath = resolveSecretFilePath(
        credential.secretFilePath,
        this.env,
      );
      return readSecretFileKey(secretPath, {
        ...this.secretFileOptions,
        env: this.env,
      });
    }
    throw new VaultError(
      'mode-mismatch',
      'Credential không khớp mode của vault.',
    );
  }

  private async decryptEnvelope(
    envelope: Envelope,
    credential: Credential,
  ): Promise<{ dek: Uint8Array; payload: Payload }> {
    const kek = await this.kekForUnlock(envelope, credential);
    let dek: Uint8Array;
    try {
      dek = aeadDecrypt(kek, envelope.wrap, wrapAad(envelope));
    } finally {
      memzero(kek);
    }
    if (dek.length !== 32) {
      memzero(dek);
      throw new VaultError('vault-corrupt', 'DEK không phải 256-bit.');
    }
    let plaintext: Uint8Array;
    try {
      plaintext = aeadDecrypt(
        dek,
        envelope.payload,
        payloadAad(envelope.vaultId, envelope.createdAt),
      );
    } catch (error) {
      memzero(dek);
      throw error;
    }
    try {
      const payload = JSON.parse(
        new TextDecoder().decode(plaintext),
      ) as Payload;
      if (
        payload.version !== 1 ||
        Buffer.from(payload.identity.publicKey, 'base64').length !== 32 ||
        Buffer.from(payload.identity.secretKey, 'base64').length !== 64
      ) {
        throw new VaultError('vault-corrupt', 'Payload vault không hợp lệ.');
      }
      return { dek, payload };
    } finally {
      memzero(plaintext);
    }
  }

  private buildEnvelope(
    base: Omit<Envelope, 'wrap' | 'payload'>,
    dek: Uint8Array,
    kek: Uint8Array,
    payloadBox: AeadBox,
  ): Envelope {
    return {
      ...base,
      wrap: aeadEncrypt(kek, dek, wrapAad(base)),
      payload: payloadBox,
    };
  }

  /**
   * Ghi envelope mới + verify từ đĩa bằng credential đích.
   *
   * Chính sách backup/rollback (C1):
   * - Backup chỉ là envelope ngay trước của chính lần ghi này, bọc kèm
   *   generation đích + hash; backup cũ không bao giờ được dùng để rollback.
   * - Chỉ rollback khi rename của lần ghi này đã thật sự xảy ra. Lỗi trước
   *   rename (kể cả ghi backup lỗi) không đụng file chính.
   * - Verify thành công thì xóa backup; xóa không được chỉ là cảnh báo,
   *   không rollback một envelope đã verify.
   * - Rollback thất bại: giữ cả file chính mới lẫn backup, không unlink
   *   vault, không dọn credential mới (nó còn cần cho envelope trên đĩa),
   *   và báo rollback-failed để chủ máy xử lý.
   * - Create (không có envelope trước): rollback là xóa file vừa rename,
   *   chỉ khi hash trên đĩa vẫn đúng file của lần ghi này.
   */
  private async commitEnvelope(
    envelope: Envelope,
    verifyCredential: Credential,
    options: {
      previous: { envelope: Envelope; raw: string } | null;
      cleanupOnFailure: () => Promise<void>;
    },
  ): Promise<string[]> {
    const warnings: string[] = [];
    const content = `${JSON.stringify(envelope, null, 2)}\n`;
    let renamed = false;
    let backupWritten = false;
    try {
      if (options.previous) {
        await this.hooks?.('before-backup');
        const wrapper: BackupWrapper = {
          format: BACKUP_FORMAT,
          version: VAULT_VERSION,
          vaultId: options.previous.envelope.vaultId,
          generation: options.previous.envelope.generation,
          targetGeneration: envelope.generation,
          sha256: sha256Hex(options.previous.raw),
          envelopeRaw: options.previous.raw,
        };
        if (
          wrapper.vaultId !== envelope.vaultId ||
          wrapper.targetGeneration !== wrapper.generation + 1
        ) {
          throw new VaultError(
            'write-failed',
            'Generation envelope mới không nối tiếp envelope hiện tại; không ghi.',
          );
        }
        await this.writeAtomically(
          this.backupPath,
          `${JSON.stringify(wrapper, null, 2)}\n`,
        );
        backupWritten = true;
        await this.hooks?.('after-backup');
      }
      await this.writeAtomically(this.path, content, {
        stageHooks: true,
        onRenamed: () => {
          renamed = true;
        },
      });
      await this.hooks?.('before-verify');
      const onDiskRaw = await this.readCapped(this.path, MAX_ENVELOPE_BYTES);
      if (sha256Hex(onDiskRaw) !== sha256Hex(content)) {
        throw new VaultError(
          'write-failed',
          'Envelope trên đĩa không khớp bản vừa ghi.',
        );
      }
      const onDisk = this.parseEnvelope(onDiskRaw);
      const verified = await this.decryptEnvelope(onDisk, verifyCredential);
      memzero(verified.dek);
      await this.hooks?.('after-verify');
    } catch (error) {
      if (!renamed) {
        // File chính chưa bị đụng: chỉ dọn backup của chính lần ghi này.
        if (backupWritten) {
          await unlink(this.backupPath).catch(() => undefined);
          await this.fsyncDir(dirname(this.path));
        }
        await options.cleanupOnFailure();
        if (error instanceof VaultError) throw error;
        throw new VaultError(
          'write-failed',
          'Ghi vault bị gián đoạn trước khi thay file chính; envelope hiện tại không đổi.',
        );
      }
      // Rename đã xảy ra: rollback về đúng backup của lần ghi này.
      try {
        await this.hooks?.('before-rollback');
        if (options.previous) {
          const backupRaw = await this.readCapped(
            this.backupPath,
            MAX_BACKUP_BYTES,
          );
          const { wrapper } = this.parseBackupWrapper(backupRaw);
          if (
            wrapper.vaultId !== envelope.vaultId ||
            wrapper.targetGeneration !== envelope.generation ||
            wrapper.envelopeRaw !== options.previous.raw
          ) {
            throw new VaultError(
              'backup-invalid',
              'Backup không thuộc lần ghi này.',
            );
          }
          await this.writeAtomically(this.path, wrapper.envelopeRaw);
          const restoredRaw = await this.readCapped(
            this.path,
            MAX_ENVELOPE_BYTES,
          );
          if (sha256Hex(restoredRaw) !== wrapper.sha256) {
            throw new VaultError(
              'write-failed',
              'Rollback ghi xong nhưng hash không khớp backup.',
            );
          }
          await unlink(this.backupPath).catch(() => undefined);
          await this.fsyncDir(dirname(this.path));
        } else {
          const onDiskRaw = await this.readCapped(
            this.path,
            MAX_ENVELOPE_BYTES,
          );
          if (sha256Hex(onDiskRaw) !== sha256Hex(content)) {
            throw new VaultError(
              'write-failed',
              'File trên đĩa không còn là bản vừa tạo; không xóa.',
            );
          }
          await unlink(this.path);
          await this.fsyncDir(dirname(this.path));
        }
      } catch {
        // Giữ cả hai file và credential mới; chủ máy quyết định tiếp.
        throw new VaultError(
          'rollback-failed',
          'Ghi vault thất bại và rollback cũng thất bại. Cả file vault hiện tại lẫn file backup đều được giữ nguyên, credential mới chưa bị dọn; kiểm tra thủ công trước khi thử lại.',
        );
      }
      await options.cleanupOnFailure();
      if (error instanceof VaultError) throw error;
      throw new VaultError(
        'write-failed',
        'Ghi vault bị gián đoạn; đã rollback về envelope trước đó.',
      );
    }
    if (backupWritten) {
      try {
        await unlink(this.backupPath);
        await this.fsyncDir(dirname(this.path));
      } catch {
        warnings.push(
          'Envelope mới đã verify nhưng chưa xóa được file backup; backup chỉ khôi phục được qua restore explicit và sẽ bị ghi đè ở lần ghi sau.',
        );
      }
    }
    return warnings;
  }

  // ---- vòng đời ----

  async create(
    credential: Credential,
    extras: VaultPayloadExtras = {},
  ): Promise<VaultSession> {
    await initSodium();
    // Thao tác ghi khóa session cũ trước: không giữ trạng thái unlocked
    // xuyên qua một lần tạo/thay credential, kể cả khi nó thất bại.
    this.lock();
    try {
      return await this.withLock(async () => {
        const inspected = await this.inspect();
        if (inspected.kind === 'ok') {
          throw new VaultError(
            'vault-exists',
            'Vault đã tồn tại; không ghi đè identity. Mở khóa hoặc migrate thay vì tạo mới.',
          );
        }
        if (inspected.kind !== 'missing') {
          throw new VaultError(
            inspected.kind === 'unreadable'
              ? 'vault-unreadable'
              : 'vault-corrupt',
            'File vault hiện tại hỏng/không đọc được; không ghi đè. Xử lý thủ công hoặc restore explicit từ backup.',
          );
        }
        if (inspected.backupAvailable) {
          throw new VaultError(
            'vault-exists',
            'File vault chính không còn nhưng vẫn có backup; không tạo identity mới đè lên đường khôi phục duy nhất. Restore explicit hoặc tự lưu trữ/xóa backup trước.',
          );
        }
        const vaultId = randomUUID();
        const createdAt = new Date().toISOString();
        const dek = randomBytes(32);
        const identity = createIdentity();
        const payload: Payload = {
          version: 1,
          identity: {
            publicKey: Buffer.from(identity.publicKey).toString('base64'),
            secretKey: Buffer.from(identity.secretKey).toString('base64'),
          },
          gatewayKeys: extras.gatewayKeys ?? {},
          longTermToken: extras.longTermToken ?? null,
        };
        memzero(identity.secretKey);
        const plaintext = new TextEncoder().encode(JSON.stringify(payload));
        const payloadBox = aeadEncrypt(
          dek,
          plaintext,
          payloadAad(vaultId, createdAt),
        );
        memzero(plaintext);

        const prepared = await this.prepareKek(credential, vaultId);
        try {
          const envelope = this.buildEnvelope(
            {
              format: FORMAT,
              version: VAULT_VERSION,
              vaultId,
              createdAt,
              generation: 1,
              mode: credential.mode,
              kdf: prepared.kdf,
              keyring: prepared.keyring,
            },
            dek,
            prepared.kek,
            payloadBox,
          );
          await this.commitEnvelope(envelope, credential, {
            previous: null,
            cleanupOnFailure: prepared.cleanup,
          });
        } catch (error) {
          memzero(dek);
          throw error;
        } finally {
          memzero(prepared.kek);
        }
        this.session = new VaultSession(dek, payload);
        return this.session;
      });
    } finally {
      zeroCredential(credential);
    }
  }

  async unlock(credential: Credential): Promise<VaultSession> {
    await initSodium();
    // Unlock thất bại không giữ session cũ: khóa trước khi thử.
    this.lock();
    try {
      const { envelope } = await this.loadEnvelope();
      const { dek, payload } = await this.decryptEnvelope(envelope, credential);
      this.session = new VaultSession(dek, payload);
      return this.session;
    } finally {
      zeroCredential(credential);
    }
  }

  /** Xác thực credential hiện tại mà không tạo session (CLI hỏi credential
   * mới chỉ sau khi bước này qua). Buffer passphrase bị memzero như unlock. */
  async verifyCredential(credential: Credential): Promise<void> {
    await initSodium();
    try {
      const { envelope } = await this.loadEnvelope();
      const { dek } = await this.decryptEnvelope(envelope, credential);
      memzero(dek);
    } finally {
      zeroCredential(credential);
    }
  }

  lock(): void {
    this.session?.lock();
    this.session = null;
  }

  async changePassword(
    oldPassword: Uint8Array,
    newPassword: Uint8Array,
  ): Promise<string[]> {
    await initSodium();
    this.lock();
    const oldCredential: Credential = {
      mode: 'passphrase',
      password: oldPassword,
    };
    const newCredential: Credential = {
      mode: 'passphrase',
      password: newPassword,
    };
    try {
      return await this.withLock(async () => {
        const previous = await this.loadEnvelope();
        const { envelope } = previous;
        if (envelope.mode !== 'passphrase') {
          throw new VaultError(
            'mode-mismatch',
            'Chỉ vault passphrase mới đổi password được.',
          );
        }
        const { dek } = await this.decryptEnvelope(envelope, oldCredential);
        try {
          const prepared = await this.prepareKek(
            newCredential,
            envelope.vaultId,
          );
          try {
            const next = this.buildEnvelope(
              {
                format: envelope.format,
                version: envelope.version,
                vaultId: envelope.vaultId,
                createdAt: envelope.createdAt,
                generation: envelope.generation + 1,
                mode: 'passphrase',
                kdf: prepared.kdf,
                keyring: null,
              },
              dek,
              prepared.kek,
              envelope.payload,
            );
            return await this.commitEnvelope(next, newCredential, {
              previous,
              cleanupOnFailure: prepared.cleanup,
            });
          } finally {
            memzero(prepared.kek);
          }
        } finally {
          memzero(dek);
        }
      });
    } finally {
      memzero(oldPassword);
      memzero(newPassword);
    }
  }

  async migrate(
    current: Credential,
    target: Credential,
  ): Promise<MigrationResult> {
    await initSodium();
    this.lock();
    try {
      return await this.withLock(async () => {
        const previous = await this.loadEnvelope();
        const { envelope } = previous;
        if (current.mode === target.mode) {
          throw new VaultError(
            'migration-same-mode',
            'Migration cùng mode không có ý nghĩa; passphrase dùng change-password.',
          );
        }
        // Xác thực mode hiện tại trước khi chuẩn bị credential đích.
        const { dek } = await this.decryptEnvelope(envelope, current);
        let warnings: string[];
        try {
          const prepared = await this.prepareKek(target, envelope.vaultId);
          try {
            const next = this.buildEnvelope(
              {
                format: envelope.format,
                version: envelope.version,
                vaultId: envelope.vaultId,
                createdAt: envelope.createdAt,
                generation: envelope.generation + 1,
                mode: target.mode,
                kdf: prepared.kdf,
                keyring: prepared.keyring,
              },
              dek,
              prepared.kek,
              envelope.payload,
            );
            warnings = await this.commitEnvelope(next, target, {
              previous,
              cleanupOnFailure: prepared.cleanup,
            });
          } finally {
            memzero(prepared.kek);
          }
        } finally {
          memzero(dek);
        }
        if (envelope.mode === 'keyring') {
          const deleted = await this.keyring
            .delete(KEYRING_SERVICE, `vault-${envelope.vaultId}`)
            .catch(() => false);
          if (!deleted) {
            warnings.push(
              'Migration đã xong nhưng chưa xóa được KEK cũ khỏi keyring; hãy xóa thủ công entry của vault.',
            );
          }
        }
        return { from: envelope.mode, to: target.mode, warnings };
      });
    } finally {
      zeroCredential(current);
      zeroCredential(target);
    }
  }

  /**
   * Khôi phục explicit từ backup: đường duy nhất dùng .bak ngoài rollback
   * của chính lần ghi. Cần gõ đúng RESTORE, chỉ chạy khi file chính mất
   * hoặc hỏng (file chính còn tốt thì từ chối để không hồi sinh credential/
   * mode cũ), và backup phải khớp hash/generation. Thất bại giữ cả hai file.
   */
  async restoreFromBackup(confirmation: string): Promise<string[]> {
    await initSodium();
    if (confirmation !== 'RESTORE') {
      throw new VaultError(
        'backup-restore-confirmation-required',
        'Khôi phục từ backup có thể hồi sinh credential/mode cũ và cần gõ đúng RESTORE để xác nhận.',
      );
    }
    this.lock();
    return this.withLock(async () => {
      const inspected = await this.inspect();
      if (inspected.kind === 'ok') {
        throw new VaultError(
          'vault-exists',
          'File vault chính còn hợp lệ nên không khôi phục backup đè lên (tránh hồi sinh credential/mode cũ).',
        );
      }
      let backupRaw: string;
      try {
        backupRaw = await this.readCapped(this.backupPath, MAX_BACKUP_BYTES);
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code === 'ENOENT') {
          throw new VaultError(
            'backup-missing',
            'Không có file backup để khôi phục.',
          );
        }
        throw new VaultError(
          'backup-invalid',
          'Không đọc được file backup; cả hai file được giữ nguyên.',
        );
      }
      const { wrapper } = this.parseBackupWrapper(backupRaw);
      try {
        await this.writeAtomically(this.path, wrapper.envelopeRaw);
        const restoredRaw = await this.readCapped(
          this.path,
          MAX_ENVELOPE_BYTES,
        );
        if (sha256Hex(restoredRaw) !== wrapper.sha256) {
          throw new Error('hash mismatch after restore');
        }
      } catch {
        throw new VaultError(
          'write-failed',
          'Khôi phục từ backup thất bại; file backup được giữ nguyên để thử lại.',
        );
      }
      const warnings: string[] = [];
      try {
        await unlink(this.backupPath);
        await this.fsyncDir(dirname(this.path));
      } catch {
        warnings.push(
          'Đã khôi phục vault nhưng chưa xóa được file backup; restore lại sẽ bị từ chối vì file chính đã hợp lệ.',
        );
      }
      return warnings;
    });
  }

  // ---- locked gate ----

  private assertUnlocked(): VaultSession {
    if (!this.session || this.session.locked) {
      throw new VaultError(
        'locked',
        'Agent đang LOCKED: không execute command, không gọi gateway, không giải mã dữ liệu nghiệp vụ.',
      );
    }
    return this.session;
  }

  executeCommand<T>(run: (session: VaultSession) => T): T {
    return run(this.assertUnlocked());
  }

  gatewayCall<T>(run: (session: VaultSession) => T): T {
    return run(this.assertUnlocked());
  }

  decryptBusinessData<T>(run: (session: VaultSession) => T): T {
    return run(this.assertUnlocked());
  }

  identityPublicKey(): Uint8Array {
    return this.assertUnlocked().identityPublicKey();
  }

  createNewIdentity(): never {
    this.assertUnlocked();
    throw new VaultError(
      'vault-exists',
      'Identity đã gắn với vault; tạo identity mới chỉ qua reset explicit ngoài prototype.',
    );
  }

  unlockRemotely(): never {
    throw new VaultError(
      'remote-unlock-forbidden',
      'Không mở khóa từ xa qua Web/API/Pusher. Chỉ mở khóa cục bộ tại CLI của máy Agent.',
    );
  }

  /**
   * Recovery: không backdoor/master key/cloud recovery/reset password.
   * Mất mọi phương thức mở khóa thì chỉ còn reset explicit; prototype chỉ
   * kiểm tra confirm và giữ nguyên vault cũ, không tự xóa.
   */
  requestReset(confirmation: string): { vaultPreserved: true; action: string } {
    if (confirmation !== 'RESET') {
      throw new VaultError(
        'reset-confirmation-required',
        'Reset vault mất identity cũ và cần gõ đúng RESET để xác nhận. Không có cách khôi phục password/secret đã mất.',
      );
    }
    return {
      vaultPreserved: true,
      action:
        'Prototype không tự xóa vault cũ. Chủ máy tự lưu trữ/xóa file vault thủ công rồi chạy setup lại và ghép lại thiết bị.',
    };
  }

  /** Kiểm tra file vault có tồn tại trên đĩa không (không đọc nội dung). */
  async existsOnDisk(): Promise<boolean> {
    try {
      await stat(this.path);
      return true;
    } catch {
      return false;
    }
  }
}
