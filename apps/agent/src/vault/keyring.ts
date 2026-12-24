import { randomBytes, randomUUID } from 'node:crypto';
import { VaultError } from './errors.js';

export const KEYRING_SERVICE = 'ponta-agent-vault';

export type KeyringErrorCategory =
  'locked' | 'denied' | 'unavailable' | 'generic';

export interface KeyringProbeResult {
  available: boolean;
  category: 'available' | KeyringErrorCategory;
}

/**
 * Adapter keyring để test bằng fake; production dùng RealKeyringAdapter.
 * get trả null khi entry không tồn tại (missing), throw khi store lỗi.
 */
export interface KeyringAdapter {
  get(service: string, account: string): Promise<Uint8Array | null>;
  set(service: string, account: string, secret: Uint8Array): Promise<void>;
  delete(service: string, account: string): Promise<boolean>;
  probe(): Promise<KeyringProbeResult>;
}

/**
 * Phân loại lỗi keyring từ code/message của backend. Message gốc không bao
 * giờ được đưa vào lỗi ném ra ngoài (tránh rò chi tiết/secret).
 */
export function classifyKeyringError(error: unknown): KeyringErrorCategory {
  const code =
    typeof error === 'object' && error !== null && 'code' in error
      ? String((error as { code: unknown }).code)
      : '';
  const message = error instanceof Error ? error.message : String(error ?? '');
  const text = `${code} ${message}`.toLowerCase();
  if (/locked|is locked|collection.*lock/.test(text)) return 'locked';
  if (
    /denied|eacces|eperm|not authorized|permission|cancel|dismiss|user.*(refus|reject)/.test(
      text,
    )
  )
    return 'denied';
  if (
    /unavailable|headless|no display|dbus|d-bus|org\.freedesktop\.secrets|secret service|service unknown|no such interface|not activatable|enoent/.test(
      text,
    )
  )
    return 'unavailable';
  return 'generic';
}

export function keyringVaultError(category: KeyringErrorCategory): VaultError {
  switch (category) {
    case 'locked':
      return new VaultError(
        'keyring-locked',
        'Keyring đang bị khóa. Mở khóa keyring của hệ điều hành rồi thử lại; vault không tự chuyển mode.',
      );
    case 'denied':
      return new VaultError(
        'keyring-denied',
        'Truy cập keyring bị từ chối. Vault vẫn LOCKED và không tự chuyển mode.',
      );
    case 'unavailable':
      return new VaultError(
        'keyring-unavailable',
        'Không có Secret Service khả dụng (headless/thiếu D-Bus). Vault vẫn LOCKED; không fallback keyutils, không tự chuyển mode.',
      );
    default:
      return new VaultError(
        'keyring-generic',
        'Keyring báo lỗi không phân loại được. Vault vẫn LOCKED và không tự chuyển mode.',
      );
  }
}

async function guard<T>(operation: () => Promise<T> | T): Promise<T> {
  try {
    return await operation();
  } catch (error) {
    if (error instanceof VaultError) throw error;
    throw keyringVaultError(classifyKeyringError(error));
  }
}

/** Entry keyring tối thiểu; tiêm trong test để không chạm keyring thật. */
export interface KeyringEntryLike {
  getSecret(): Uint8Array | number[] | null;
  setSecret(secret: Uint8Array): void;
  deleteCredential(): boolean;
}

export type KeyringEntryFactory = (
  service: string,
  account: string,
) => Promise<KeyringEntryLike>;

/**
 * Adapter thật dùng @napi-rs/keyring Entry.
 * Linux luôn pin { linux: { store: 'secret-service' } }: tuyệt đối không
 * fallback sang kernel keyutils (mất khi reboot, ranh giới khác hẳn).
 * Windows dùng Credential Manager, macOS dùng Keychain qua cùng thư viện;
 * tùy chọn `linux` bị bỏ qua trên các nền tảng đó.
 */
export class RealKeyringAdapter implements KeyringAdapter {
  private readonly entryFactory: KeyringEntryFactory;

  constructor(entryFactory?: KeyringEntryFactory) {
    this.entryFactory =
      entryFactory ??
      (async (service, account) => {
        const { Entry } = await import('@napi-rs/keyring');
        const entry = new Entry(service, account, {
          linux: { store: 'secret-service' },
        });
        return {
          getSecret: () => entry.getSecret(),
          setSecret: (secret) => entry.setSecret(secret),
          deleteCredential: () => entry.deleteCredential(),
        };
      });
  }

  private entry(service: string, account: string) {
    return this.entryFactory(service, account);
  }

  async get(service: string, account: string): Promise<Uint8Array | null> {
    return guard(async () => {
      const entry = await this.entry(service, account);
      const secret = entry.getSecret();
      return secret === null ? null : Uint8Array.from(secret);
    });
  }

  async set(
    service: string,
    account: string,
    secret: Uint8Array,
  ): Promise<void> {
    await guard(async () => {
      const entry = await this.entry(service, account);
      entry.setSecret(secret);
    });
  }

  async delete(service: string, account: string): Promise<boolean> {
    return guard(async () => {
      const entry = await this.entry(service, account);
      return entry.deleteCredential();
    });
  }

  /**
   * Probe thật: ghi một entry probe ngẫu nhiên (account + giá trị ngẫu
   * nhiên, không phải secret của vault), đọc lại so khớp, rồi xóa trong
   * mọi trường hợp. Probe chỉ-đọc không chứng minh được quyền ghi — setup
   * từng chọn keyring rồi mới fail lúc tạo vault. Cleanup thất bại cũng
   * coi như không khả dụng: không để lại entry probe trong keyring thật.
   */
  async probe(): Promise<KeyringProbeResult> {
    const account = `probe-${randomUUID()}`;
    const value = randomBytes(32);
    let result: KeyringProbeResult;
    try {
      await this.set(KEYRING_SERVICE, account, value);
      const readBack = await this.get(KEYRING_SERVICE, account);
      const matches =
        readBack !== null &&
        readBack.length === value.length &&
        readBack.every((byte, index) => byte === value[index]);
      if (readBack) readBack.fill(0);
      result = matches
        ? { available: true, category: 'available' }
        : { available: false, category: 'generic' };
    } catch (error) {
      result = {
        available: false,
        category:
          error instanceof VaultError
            ? error.code === 'keyring-locked'
              ? 'locked'
              : error.code === 'keyring-denied'
                ? 'denied'
                : error.code === 'keyring-unavailable'
                  ? 'unavailable'
                  : 'generic'
            : classifyKeyringError(error),
      };
    } finally {
      value.fill(0);
    }
    try {
      await this.delete(KEYRING_SERVICE, account);
    } catch {
      // Không cleanup được thì không tuyên bố keyring khả dụng.
      if (result.available) {
        result = { available: false, category: 'generic' };
      }
    }
    return result;
  }
}
