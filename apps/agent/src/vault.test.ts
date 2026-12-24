import { spawnSync } from 'node:child_process';
import {
  access,
  chmod,
  mkdir,
  mkdtemp,
  readFile,
  stat,
  symlink,
  unlink,
  utimes,
  writeFile,
} from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  AgentVault,
  type Credential,
  DEFAULT_KDF_PARAMS,
  defaultVaultPath,
  type KeyringAdapter,
  RealKeyringAdapter,
  VaultError,
  type VaultHooks,
} from './index.js';
import { classifyKeyringError } from './vault/keyring.js';
import {
  parseSecretFileBytes,
  readSecretFileKey,
} from './vault/secret-file.js';

// Low KDF params ONLY via explicit test injection.
const TEST_KDF = { opsLimit: 1, memLimit: 32 * 1024 };
const FAKE_TOKEN = 'fake-long-term-token-do-not-leak-0123456789';
const FAKE_GATEWAY = 'fake-gateway-key-do-not-leak-abcdef';

function pw(text: string): Credential {
  return { mode: 'passphrase', password: new TextEncoder().encode(text) };
}

class FakeKeyring implements KeyringAdapter {
  store = new Map<string, Uint8Array>();
  getCalls: string[] = [];
  behavior: 'normal' | 'locked' | 'denied' | 'unavailable' | 'generic' =
    'normal';
  private guard() {
    if (this.behavior === 'locked')
      throw new Error('Collection is locked (secret-service)');
    if (this.behavior === 'denied')
      throw new Error('Access denied by user prompt');
    if (this.behavior === 'unavailable')
      throw new Error(
        'org.freedesktop.secrets service unknown, no display (headless)',
      );
    if (this.behavior === 'generic')
      throw new Error('weird backend failure xyz');
  }
  async get(service: string, account: string) {
    this.getCalls.push(`${service}/${account}`);
    this.guard();
    const value = this.store.get(`${service}/${account}`);
    return value ? new Uint8Array(value) : null;
  }
  async set(service: string, account: string, secret: Uint8Array) {
    this.guard();
    this.store.set(`${service}/${account}`, new Uint8Array(secret));
  }
  async delete(service: string, account: string) {
    this.guard();
    return this.store.delete(`${service}/${account}`);
  }
  async probe() {
    // Mirror the real adapter contract: write-read-delete a random probe
    // entry and always clean it up.
    const account = `probe-${Math.random().toString(36).slice(2)}-${Date.now()}`;
    const value = new Uint8Array(32).fill(7);
    try {
      await this.set('ponta-agent-vault', account, value);
      const readBack = await this.get('ponta-agent-vault', account);
      if (!readBack || readBack.length !== value.length) {
        return { available: false, category: 'generic' as const };
      }
      return { available: true, category: 'available' as const };
    } catch (error) {
      const category = classifyKeyringError(error);
      return { available: false, category };
    } finally {
      await this.delete('ponta-agent-vault', account).catch(() => false);
    }
  }
}

async function tempVault(
  options: {
    keyring?: FakeKeyring;
    hooks?: VaultHooks;
    env?: Record<string, string | undefined>;
    lockStaleMs?: number;
  } = {},
) {
  const dir = await mkdtemp(join(tmpdir(), 'ponta-vault-test-'));
  const path = join(dir, 'vault.json');
  const keyring = options.keyring ?? new FakeKeyring();
  const make = (hooks?: VaultHooks) =>
    new AgentVault({
      path,
      keyring,
      env: options.env ?? {},
      kdfParams: TEST_KDF,
      allowWeakKdfForTests: true,
      hooks: hooks ?? options.hooks,
      lockStaleMs: options.lockStaleMs,
    });
  return { dir, path, keyring, make, vault: make() };
}

async function writeSecretFile(
  dir: string,
  name = 'secret.key',
  key?: Uint8Array,
) {
  const bytes = key ?? new Uint8Array(32).map((_, i) => (i * 7 + 3) % 251);
  const path = join(dir, name);
  await writeFile(path, Buffer.from(bytes).toString('base64'), { mode: 0o600 });
  await chmod(path, 0o600);
  return { path, bytes };
}

function pub(session: { identityPublicKey(): Uint8Array }): string {
  return Buffer.from(session.identityPublicKey()).toString('hex');
}

describe('envelope + passphrase mode', () => {
  it('mặc định KDF production Argon2id ops=2 mem=64MiB', () => {
    expect(DEFAULT_KDF_PARAMS).toEqual({
      opsLimit: 2,
      memLimit: 64 * 1024 * 1024,
    });
  });

  it('từ chối KDF yếu khi không có injection test rõ ràng', async () => {
    const { path, keyring } = await tempVault();
    const vault = new AgentVault({
      path,
      keyring,
      env: {},
      kdfParams: TEST_KDF,
    });
    await expect(
      vault.create(pw('correct horse battery')),
    ).rejects.toMatchObject({
      code: 'kdf-too-weak',
    });
  });

  it('create/unlock passphrase, restart LOCKED, identity giữ nguyên', async () => {
    const { vault, make, path } = await tempVault();
    const session = await vault.create(pw('correct horse battery'), {
      gatewayKeys: { sample: FAKE_GATEWAY },
      longTermToken: FAKE_TOKEN,
    });
    const identity = pub(session);
    expect(identity).toHaveLength(64);
    vault.lock();
    expect(vault.locked).toBe(true);

    const restarted = make();
    expect(await restarted.status()).toMatchObject({
      exists: true,
      locked: true,
      mode: 'passphrase',
    });
    const reopened = await restarted.unlock(pw('correct horse battery'));
    expect(pub(reopened)).toBe(identity);
    expect(reopened.getGatewayKey('sample')).toBe(FAKE_GATEWAY);

    const envelope = JSON.parse(await readFile(path, 'utf8'));
    expect(envelope.version).toBe(2);
    expect(envelope.generation).toBe(1);
    expect(envelope.kdf).toMatchObject({
      name: 'argon2id',
      version: 1,
      ...TEST_KDF,
    });
    expect(Buffer.from(envelope.kdf.salt, 'base64')).toHaveLength(16);
    const mode = (await stat(path)).mode & 0o777;
    expect(mode).toBe(0o600);
  });

  it('sai password: lỗi rõ, file không đổi, vẫn locked', async () => {
    const { vault, make, path } = await tempVault();
    await vault.create(pw('right-password-1'));
    vault.lock();
    const before = await readFile(path);
    const restarted = make();
    await expect(
      restarted.unlock(pw('wrong-password-1')),
    ).rejects.toMatchObject({
      code: 'unlock-failed',
    });
    expect(restarted.locked).toBe(true);
    expect(await readFile(path)).toEqual(before);
  });

  it('đổi password rewrap cùng DEK/identity/payload, password cũ hết tác dụng', async () => {
    const { vault, make, path } = await tempVault();
    const session = await vault.create(pw('old-password-123'), {
      longTermToken: FAKE_TOKEN,
    });
    const identity = pub(session);
    const payloadBefore = JSON.parse(await readFile(path, 'utf8')).payload;
    await vault.changePassword(
      new TextEncoder().encode('old-password-123'),
      new TextEncoder().encode('new-password-456'),
    );
    const payloadAfter = JSON.parse(await readFile(path, 'utf8')).payload;
    expect(payloadAfter).toEqual(payloadBefore);
    const restarted = make();
    await expect(
      restarted.unlock(pw('old-password-123')),
    ).rejects.toMatchObject({
      code: 'unlock-failed',
    });
    expect(pub(await restarted.unlock(pw('new-password-456')))).toBe(identity);
  });

  it('không ghi plaintext secret/password xuống đĩa', async () => {
    const { vault, path } = await tempVault();
    await vault.create(pw('super-secret-passphrase-xyz'), {
      gatewayKeys: { sample: FAKE_GATEWAY },
      longTermToken: FAKE_TOKEN,
    });
    const raw = await readFile(path, 'utf8');
    for (const secret of [
      'super-secret-passphrase-xyz',
      FAKE_GATEWAY,
      FAKE_TOKEN,
    ]) {
      expect(raw).not.toContain(secret);
      expect(raw).not.toContain(Buffer.from(secret).toString('base64'));
    }
  });

  it('tamper payload/metadata/ciphertext đều bị từ chối', async () => {
    interface MutableEnvelope {
      payload: { ciphertext: string };
      wrap: { ciphertext: string };
      mode: string;
      kdf: { opsLimit: number };
    }
    for (const mutate of [
      (e: MutableEnvelope) => {
        e.payload.ciphertext = flip(e.payload.ciphertext);
      },
      (e: MutableEnvelope) => {
        e.wrap.ciphertext = flip(e.wrap.ciphertext);
      },
      (e: MutableEnvelope) => {
        e.mode = 'keyring';
      },
      (e: MutableEnvelope) => {
        e.kdf.opsLimit = 9;
      },
    ]) {
      const { vault, make, path } = await tempVault();
      await vault.create(pw('tamper-password-1'));
      vault.lock();
      const envelope = JSON.parse(await readFile(path, 'utf8'));
      mutate(envelope);
      await writeFile(path, JSON.stringify(envelope));
      await expect(
        make().unlock(pw('tamper-password-1')),
      ).rejects.toBeInstanceOf(VaultError);
    }
  });

  it('file corrupt: KHÔNG tự khôi phục từ backup, lỗi rõ và file giữ nguyên', async () => {
    const { vault, make, path } = await tempVault();
    await vault.create(pw('corrupt-password-1'));
    await vault.changePassword(
      new TextEncoder().encode('corrupt-password-1'),
      new TextEncoder().encode('corrupt-password-2'),
    );
    // Backup của lần ghi thành công phải đã bị xóa/niêm phong.
    await expect(access(`${path}.bak`)).rejects.toBeTruthy();
    const raw = await readFile(path, 'utf8');
    await writeFile(path, raw.slice(0, 40));
    const corruptBytes = await readFile(path);
    await expect(make().unlock(pw('corrupt-password-2'))).rejects.toMatchObject(
      { code: 'vault-corrupt' },
    );
    expect(await readFile(path)).toEqual(corruptBytes);
    const status = await make().status();
    expect(status).toMatchObject({
      exists: true,
      locked: true,
      corrupt: true,
      backupAvailable: false,
    });
  });
});

function flip(b64: string): string {
  const bytes = Buffer.from(b64, 'base64');
  bytes[0] ^= 1;
  return bytes.toString('base64');
}

describe('keyring mode (fake adapter, không ghi keyring thật)', () => {
  it('create/unlock bình thường, KEK không nằm trong file', async () => {
    const { vault, make, path, keyring } = await tempVault();
    const session = await vault.create({ mode: 'keyring' });
    const identity = pub(session);
    expect(keyring.store.size).toBe(1);
    const kek = [...keyring.store.values()][0];
    expect(kek).toHaveLength(32);
    const raw = await readFile(path, 'utf8');
    expect(raw).not.toContain(Buffer.from(kek).toString('base64'));
    vault.lock();
    expect(pub(await make().unlock({ mode: 'keyring' }))).toBe(identity);
  });

  it('missing entry: LOCKED lỗi rõ, không tự sinh KEK mới, không chuyển mode', async () => {
    const { vault, make, keyring, path } = await tempVault();
    await vault.create({ mode: 'keyring' });
    vault.lock();
    keyring.store.clear();
    const before = await readFile(path);
    await expect(make().unlock({ mode: 'keyring' })).rejects.toMatchObject({
      code: 'keyring-missing',
    });
    expect(keyring.store.size).toBe(0);
    expect(await readFile(path)).toEqual(before);
  });

  it.each([
    ['locked', 'keyring-locked'],
    ['denied', 'keyring-denied'],
    ['unavailable', 'keyring-unavailable'],
    ['generic', 'keyring-generic'],
  ] as const)(
    'phân loại lỗi keyring %s -> %s, không lộ message gốc',
    async (behavior, code) => {
      const { vault, make, keyring } = await tempVault();
      await vault.create({ mode: 'keyring' });
      vault.lock();
      keyring.behavior = behavior;
      const error = await make()
        .unlock({ mode: 'keyring' })
        .catch((e: unknown) => e);
      expect(error).toMatchObject({ code });
      expect(String((error as Error).message)).not.toContain('xyz');
      expect(String((error as Error).message)).not.toContain('org.freedesktop');
    },
  );

  it('probe headless/unavailable thất bại và không để lại entry nào', async () => {
    const keyring = new FakeKeyring();
    keyring.behavior = 'unavailable';
    expect(await keyring.probe()).toEqual({
      available: false,
      category: 'unavailable',
    });
    expect(keyring.store.size).toBe(0);
  });

  it('classifyKeyringError phân loại theo code/message đã lọc', () => {
    expect(classifyKeyringError(new Error('The collection is locked'))).toBe(
      'locked',
    );
    expect(
      classifyKeyringError(Object.assign(new Error('x'), { code: 'EACCES' })),
    ).toBe('denied');
    expect(
      classifyKeyringError(
        new Error('No such interface org.freedesktop.Secret'),
      ),
    ).toBe('unavailable');
    expect(classifyKeyringError(new Error('something else'))).toBe('generic');
  });
});

describe('secret-file mode', () => {
  it('base64/hex/raw 256-bit hợp lệ; chuỗi yếu/tùy ý bị reject', () => {
    const key = new Uint8Array(32).map((_, i) => (i * 11 + 1) % 253);
    expect(
      parseSecretFileBytes(
        new TextEncoder().encode(Buffer.from(key).toString('base64')),
      ),
    ).toEqual(key);
    expect(
      parseSecretFileBytes(
        new TextEncoder().encode(Buffer.from(key).toString('hex')),
      ),
    ).toEqual(key);
    expect(parseSecretFileBytes(key)).toEqual(key);
    for (const weak of [
      'password123',
      'a'.repeat(32),
      'x'.repeat(64),
      Buffer.alloc(16).toString('base64'),
    ]) {
      expect(() =>
        parseSecretFileBytes(new TextEncoder().encode(weak)),
      ).toThrow(VaultError);
    }
  });

  it('create/unlock qua env path; thiếu file/sai khóa => LOCKED, không tự sinh', async () => {
    const { dir, vault, make } = await tempVault();
    const secret = await writeSecretFile(dir);
    const session = await vault.create({
      mode: 'secret-file',
      secretFilePath: secret.path,
    });
    const identity = pub(session);
    vault.lock();
    expect(
      pub(
        await make().unlock({
          mode: 'secret-file',
          secretFilePath: secret.path,
        }),
      ),
    ).toBe(identity);
    await expect(
      make().unlock({
        mode: 'secret-file',
        secretFilePath: join(dir, 'missing.key'),
      }),
    ).rejects.toMatchObject({ code: 'secret-file-missing' });
    const wrong = await writeSecretFile(
      dir,
      'wrong.key',
      new Uint8Array(32).fill(9),
    );
    await expect(
      make().unlock({ mode: 'secret-file', secretFilePath: wrong.path }),
    ).rejects.toMatchObject({ code: 'unlock-failed' });
  });

  it('đọc path từ PONTA_VAULT_SECRET_FILE và $CREDENTIALS_DIRECTORY', async () => {
    const { dir, vault, make } = await tempVault();
    const secret = await writeSecretFile(dir, 'ponta_vault_key');
    await vault.create({ mode: 'secret-file', secretFilePath: secret.path });
    vault.lock();
    const viaEnv = new AgentVault({
      path: vault.path,
      keyring: new FakeKeyring(),
      env: {
        PONTA_VAULT_MODE: 'secret-file',
        PONTA_VAULT_SECRET_FILE: secret.path,
      },
      kdfParams: TEST_KDF,
      allowWeakKdfForTests: true,
    });
    await viaEnv.unlock({ mode: 'secret-file' });
    const viaCreds = new AgentVault({
      path: vault.path,
      keyring: new FakeKeyring(),
      env: { CREDENTIALS_DIRECTORY: dir },
      kdfParams: TEST_KDF,
      allowWeakKdfForTests: true,
    });
    await viaCreds.unlock({ mode: 'secret-file' });
    expect(make).toBeDefined();
  });

  it('permissions quá rộng/owner sai bị reject; symlink xét theo đích sau realpath', async () => {
    const { dir } = await tempVault();
    const secret = await writeSecretFile(dir);
    await chmod(secret.path, 0o644);
    await expect(readSecretFileKey(secret.path)).rejects.toMatchObject({
      code: 'secret-file-permissions',
    });
    await chmod(secret.path, 0o600);
    const link = join(dir, 'link.key');
    await symlink(secret.path, link);
    // Đích sau realpath là file 0600 của đúng owner: được phép.
    expect(await readSecretFileKey(link)).toEqual(secret.bytes);
    // Nhưng symlink tới file 0644 ngoài vùng secret vẫn bị reject theo đích.
    await chmod(secret.path, 0o644);
    await expect(readSecretFileKey(link)).rejects.toMatchObject({
      code: 'secret-file-permissions',
    });
    await chmod(secret.path, 0o600);
    await expect(
      readSecretFileKey(secret.path, { uid: 999_999 }),
    ).rejects.toMatchObject({ code: 'secret-file-owner' });
    // thư mục không phải file thường
    await expect(readSecretFileKey(dir)).rejects.toMatchObject({
      code: 'secret-file-invalid',
    });
  });

  it('symlink + quyền 0444 trong $CREDENTIALS_DIRECTORY (systemd/Docker) được phép', async () => {
    const { dir } = await tempVault();
    const secret = await writeSecretFile(dir, 'ponta_vault_key');
    await chmod(secret.path, 0o444);
    const link = join(dir, 'link.key');
    await symlink(secret.path, link);
    const key = await readSecretFileKey(link, {
      env: { CREDENTIALS_DIRECTORY: dir },
    });
    expect(key).toEqual(secret.bytes);
  });
});

describe('migration 6 hướng giữ DEK/identity/payload', () => {
  const modes = ['keyring', 'passphrase', 'secret-file'] as const;
  for (const from of modes) {
    for (const to of modes) {
      if (from === to) continue;
      it(`${from} -> ${to}`, async () => {
        const { dir, vault, make, path, keyring } = await tempVault();
        const secret = await writeSecretFile(dir);
        const credential = (mode: (typeof modes)[number]): Credential =>
          mode === 'passphrase'
            ? pw('migration-password-1')
            : mode === 'secret-file'
              ? { mode, secretFilePath: secret.path }
              : { mode };
        const session = await vault.create(credential(from), {
          longTermToken: FAKE_TOKEN,
        });
        const identity = pub(session);
        const payloadBefore = JSON.parse(await readFile(path, 'utf8')).payload;
        vault.lock();

        const migrator = make();
        const result = await migrator.migrate(credential(from), credential(to));
        expect(result).toMatchObject({ from, to });
        const envelope = JSON.parse(await readFile(path, 'utf8'));
        expect(envelope.mode).toBe(to);
        expect(envelope.payload).toEqual(payloadBefore);
        if (from === 'keyring') expect(keyring.store.size).toBe(0);
        if (to === 'keyring') expect(keyring.store.size).toBe(1);

        const restarted = make();
        expect(pub(await restarted.unlock(credential(to)))).toBe(identity);
        // credential cũ không còn mở được (mode mismatch)
        await expect(make().unlock(credential(from))).rejects.toMatchObject({
          code: 'mode-mismatch',
        });
      });
    }
  }

  it('migration sai credential hiện tại: không đổi file/mode', async () => {
    const { vault, make, path } = await tempVault();
    await vault.create(pw('right-password-999'));
    vault.lock();
    const before = await readFile(path);
    await expect(
      make().migrate(pw('wrong-password-999'), { mode: 'keyring' }),
    ).rejects.toMatchObject({ code: 'unlock-failed' });
    expect(await readFile(path)).toEqual(before);
  });

  it('migration cùng mode bị reject', async () => {
    const { vault } = await tempVault();
    await vault.create({ mode: 'keyring' });
    await expect(
      vault.migrate({ mode: 'keyring' }, { mode: 'keyring' }),
    ).rejects.toMatchObject({
      code: 'migration-same-mode',
    });
  });
});

describe('atomic write / interrupted rollback', () => {
  it('hook lỗi trước rename: file gốc nguyên vẹn, unlock được bằng credential cũ', async () => {
    const { vault, make, path } = await tempVault();
    const session = await vault.create(pw('before-password-1'));
    const identity = pub(session);
    vault.lock();
    const before = await readFile(path);
    const failing = make((stage) => {
      if (stage === 'before-rename') throw new Error('simulated crash');
    });
    await expect(
      failing.migrate(pw('before-password-1'), { mode: 'keyring' }),
    ).rejects.toBeInstanceOf(VaultError);
    expect(await readFile(path)).toEqual(before);
    expect(pub(await make().unlock(pw('before-password-1')))).toBe(identity);
  });

  it('hook lỗi sau rename trước verify: rollback về envelope cũ + xóa keyring entry mới', async () => {
    const { vault, make, path, keyring } = await tempVault();
    const session = await vault.create(pw('after-password-1'));
    const identity = pub(session);
    vault.lock();
    const failing = make((stage) => {
      if (stage === 'after-rename') throw new Error('simulated crash');
    });
    await expect(
      failing.migrate(pw('after-password-1'), { mode: 'keyring' }),
    ).rejects.toBeInstanceOf(VaultError);
    expect(JSON.parse(await readFile(path, 'utf8')).mode).toBe('passphrase');
    expect(keyring.store.size).toBe(0);
    expect(pub(await make().unlock(pw('after-password-1')))).toBe(identity);
  });

  it('change-password gián đoạn sau rename: rollback password cũ', async () => {
    const { vault, make } = await tempVault();
    await vault.create(pw('stable-password-1'));
    vault.lock();
    const failing = make((stage) => {
      if (stage === 'after-rename') throw new Error('simulated crash');
    });
    await expect(
      failing.changePassword(
        new TextEncoder().encode('stable-password-1'),
        new TextEncoder().encode('stable-password-2'),
      ),
    ).rejects.toBeInstanceOf(VaultError);
    await make().unlock(pw('stable-password-1'));
  });
});

describe('locked gate + recovery', () => {
  it('locked: không execute/gateway/decrypt/identity mới/unlock từ xa; chỉ status tối thiểu', async () => {
    const { vault } = await tempVault();
    await vault.create(pw('gate-password-123'));
    vault.lock();
    let called = 0;
    const fn = () => {
      called += 1;
    };
    expect(() => vault.executeCommand(fn)).toThrowError(
      expect.objectContaining({ code: 'locked' }),
    );
    expect(() => vault.gatewayCall(fn)).toThrowError(
      expect.objectContaining({ code: 'locked' }),
    );
    expect(() => vault.decryptBusinessData(fn)).toThrowError(
      expect.objectContaining({ code: 'locked' }),
    );
    expect(() => vault.createNewIdentity()).toThrowError(
      expect.objectContaining({ code: 'locked' }),
    );
    expect(() => vault.unlockRemotely()).toThrowError(
      expect.objectContaining({ code: 'remote-unlock-forbidden' }),
    );
    expect(() => vault.identityPublicKey()).toThrowError(
      expect.objectContaining({ code: 'locked' }),
    );
    expect(called).toBe(0);
    const status = await vault.status();
    expect(status).toEqual({
      exists: true,
      locked: true,
      mode: 'passphrase',
      version: 2,
      corrupt: false,
      backupAvailable: false,
    });
  });

  it('unlocked: gate cho phép callback; lock lại thì chặn và session cũ chết', async () => {
    const { vault } = await tempVault();
    const session = await vault.create(pw('gate-password-456'));
    expect(vault.executeCommand(() => 'ran')).toBe('ran');
    expect(session.sign(new TextEncoder().encode('hello'))).toHaveLength(64);
    vault.lock();
    expect(session.locked).toBe(true);
    expect(() => session.sign(new TextEncoder().encode('hello'))).toThrowError(
      expect.objectContaining({ code: 'locked' }),
    );
  });

  it('mất password: không backdoor/reset; reset cần confirm explicit và không tự xóa vault', async () => {
    const { vault, make, path } = await tempVault();
    await vault.create(pw('lost-password-123'));
    vault.lock();
    await expect(make().unlock(pw('guessed-password'))).rejects.toMatchObject({
      code: 'unlock-failed',
    });
    expect(() => vault.requestReset('yes')).toThrowError(
      expect.objectContaining({ code: 'reset-confirmation-required' }),
    );
    const plan = vault.requestReset('RESET');
    expect(plan).toMatchObject({ vaultPreserved: true });
    expect((await stat(path)).isFile()).toBe(true);
    // API không có master key / cloud recovery
    const api = vault as unknown as Record<string, unknown>;
    expect(api.resetPassword).toBeUndefined();
    expect(api.recoverWithMasterKey).toBeUndefined();
  });

  it('tạo vault khi đã tồn tại bị reject, không ghi đè identity', async () => {
    const { vault, make } = await tempVault();
    const session = await vault.create(pw('first-password-123'));
    const identity = pub(session);
    await expect(make().create(pw('second-password-1'))).rejects.toMatchObject({
      code: 'vault-exists',
    });
    expect(pub(await make().unlock(pw('first-password-123')))).toBe(identity);
  });
});

/** Capture the .bak wrapper produced by one real write, then restore the
 * scenario a crash would leave behind: backup present, main gone/corrupt. */
async function captureBackupDuringChangePassword(
  make: (hooks?: VaultHooks) => AgentVault,
  path: string,
  oldPw: string,
  newPw: string,
): Promise<string> {
  let captured = '';
  const writer = make(async (stage) => {
    if (stage === 'after-backup') {
      captured = await readFile(`${path}.bak`, 'utf8');
    }
  });
  await writer.changePassword(
    new TextEncoder().encode(oldPw),
    new TextEncoder().encode(newPw),
  );
  expect(captured).not.toBe('');
  // Successful write seals/removes its own backup.
  await expect(access(`${path}.bak`)).rejects.toBeTruthy();
  return captured;
}

describe('PA-068 review C1: backup/rollback chỉ của chính lần ghi', () => {
  it('generation tăng mỗi lần ghi; tamper createdAt/generation bị AEAD/validate từ chối', async () => {
    const { vault, make, path } = await tempVault();
    await vault.create(pw('generation-pass-1'));
    await vault.changePassword(
      new TextEncoder().encode('generation-pass-1'),
      new TextEncoder().encode('generation-pass-2'),
    );
    const envelope = JSON.parse(await readFile(path, 'utf8'));
    expect(envelope.generation).toBe(2);
    for (const mutate of [
      (e: Record<string, unknown>) => {
        e.createdAt = '2000-01-01T00:00:00.000Z';
      },
      (e: Record<string, unknown>) => {
        e.generation = 99;
      },
    ]) {
      const copy = JSON.parse(await readFile(path, 'utf8'));
      mutate(copy);
      await writeFile(path, JSON.stringify(copy));
      await expect(
        make().unlock(pw('generation-pass-2')),
      ).rejects.toBeInstanceOf(VaultError);
      await writeFile(path, JSON.stringify(envelope));
    }
    await make().unlock(pw('generation-pass-2'));
  });

  it('lỗi trước rename: không rollback, file chính nguyên vẹn, backup của lần ghi bị xóa, keyring mới được dọn', async () => {
    const { vault, make, path, keyring } = await tempVault();
    const session = await vault.create(pw('before-rename-1'));
    const identity = pub(session);
    vault.lock();
    const before = await readFile(path);
    const failing = make((stage) => {
      if (stage === 'before-rename') throw new Error('simulated crash');
    });
    await expect(
      failing.migrate(pw('before-rename-1'), { mode: 'keyring' }),
    ).rejects.toBeInstanceOf(VaultError);
    expect(await readFile(path)).toEqual(before);
    await expect(access(`${path}.bak`)).rejects.toBeTruthy();
    expect(keyring.store.size).toBe(0);
    expect(pub(await make().unlock(pw('before-rename-1')))).toBe(identity);
  });

  it('ghi backup thất bại (bak là thư mục): không rollback về backup cũ, file chính nguyên vẹn', async () => {
    const { vault, make, path } = await tempVault();
    await vault.create(pw('backup-fail-pass-1'));
    vault.lock();
    const before = await readFile(path);
    await mkdir(`${path}.bak`);
    await expect(
      make().changePassword(
        new TextEncoder().encode('backup-fail-pass-1'),
        new TextEncoder().encode('backup-fail-pass-2'),
      ),
    ).rejects.toBeInstanceOf(VaultError);
    expect(await readFile(path)).toEqual(before);
    await make().unlock(pw('backup-fail-pass-1'));
  });

  it('rollback thành công sau rename: backup bị xóa, credential cũ dùng được, keyring mới bị dọn', async () => {
    const { vault, make, path, keyring } = await tempVault();
    await vault.create(pw('rollback-ok-pass-1'));
    vault.lock();
    const failing = make((stage) => {
      if (stage === 'after-rename') throw new Error('simulated crash');
    });
    await expect(
      failing.migrate(pw('rollback-ok-pass-1'), { mode: 'keyring' }),
    ).rejects.toBeInstanceOf(VaultError);
    expect(JSON.parse(await readFile(path, 'utf8')).mode).toBe('passphrase');
    await expect(access(`${path}.bak`)).rejects.toBeTruthy();
    expect(keyring.store.size).toBe(0);
    await make().unlock(pw('rollback-ok-pass-1'));
  });

  it('rollback thất bại: giữ cả vault mới lẫn backup, không unlink, không xóa KEK mới', async () => {
    const { vault, make, path, keyring } = await tempVault();
    await vault.create(pw('rollback-fail-1'));
    vault.lock();
    const failing = make((stage) => {
      if (stage === 'after-rename') throw new Error('simulated crash');
      if (stage === 'before-rollback') throw new Error('rollback blocked');
    });
    await expect(
      failing.migrate(pw('rollback-fail-1'), { mode: 'keyring' }),
    ).rejects.toMatchObject({ code: 'rollback-failed' });
    // Both files survive; the new (keyring) envelope is still unlockable
    // because its KEK was not cleaned up.
    expect(JSON.parse(await readFile(path, 'utf8')).mode).toBe('keyring');
    expect((await stat(`${path}.bak`)).isFile()).toBe(true);
    expect(keyring.store.size).toBe(1);
    await make().unlock({ mode: 'keyring' });
  });

  it('create lỗi trước rename không unlink file có sẵn tại đường dẫn vault', async () => {
    const { make, path } = await tempVault();
    const failing = make(async (stage) => {
      if (stage === 'before-rename') {
        await writeFile(path, 'sentinel-not-ours');
        throw new Error('simulated crash');
      }
    });
    await expect(
      failing.create(pw('create-sentinel-1')),
    ).rejects.toBeInstanceOf(VaultError);
    expect(await readFile(path, 'utf8')).toBe('sentinel-not-ours');
  });

  it('main mất + backup còn: không tự khôi phục; chỉ restore explicit có xác nhận', async () => {
    const { vault, make, path } = await tempVault();
    const session = await vault.create(pw('restore-pass-111'));
    const identity = pub(session);
    vault.lock();
    const backup = await captureBackupDuringChangePassword(
      make,
      path,
      'restore-pass-111',
      'restore-pass-222',
    );
    await writeFile(`${path}.bak`, backup, { mode: 0o600 });
    await unlink(path);
    const status = await make().status();
    expect(status).toMatchObject({ exists: false, backupAvailable: true });
    await expect(make().unlock(pw('restore-pass-111'))).rejects.toMatchObject({
      code: 'vault-missing',
    });
    // Still missing: no silent resurrection, and create refuses to clobber
    // the only recovery copy.
    await expect(access(path)).rejects.toBeTruthy();
    await expect(make().create(pw('brand-new-pass-1'))).rejects.toBeInstanceOf(
      VaultError,
    );
    await expect(make().restoreFromBackup('yes')).rejects.toMatchObject({
      code: 'backup-restore-confirmation-required',
    });
    await expect(access(path)).rejects.toBeTruthy();
    await make().restoreFromBackup('RESTORE');
    await expect(access(`${path}.bak`)).rejects.toBeTruthy();
    expect(pub(await make().unlock(pw('restore-pass-111')))).toBe(identity);
  });

  it('main corrupt + backup: restore explicit được; main còn tốt thì từ chối restore (không hồi sinh credential cũ)', async () => {
    const { vault, make, path } = await tempVault();
    await vault.create(pw('restore-pass-aaa'));
    vault.lock();
    const backup = await captureBackupDuringChangePassword(
      make,
      path,
      'restore-pass-aaa',
      'restore-pass-bbb',
    );
    await writeFile(`${path}.bak`, backup, { mode: 0o600 });
    // Main is valid at a newer generation: explicit restore must refuse.
    await expect(make().restoreFromBackup('RESTORE')).rejects.toBeInstanceOf(
      VaultError,
    );
    await make().unlock(pw('restore-pass-bbb'));
    // Now corrupt the main file: restore becomes possible, explicitly.
    await writeFile(path, '{"truncated":');
    await expect(make().unlock(pw('restore-pass-aaa'))).rejects.toMatchObject({
      code: 'vault-corrupt',
    });
    await make().restoreFromBackup('RESTORE');
    await make().unlock(pw('restore-pass-aaa'));
  });

  it('backup bị sửa (hash/envelope) bị từ chối restore, giữ cả hai file', async () => {
    const { vault, make, path } = await tempVault();
    await vault.create(pw('tamper-bak-pass-1'));
    vault.lock();
    const backup = await captureBackupDuringChangePassword(
      make,
      path,
      'tamper-bak-pass-1',
      'tamper-bak-pass-2',
    );
    const wrapper = JSON.parse(backup);
    wrapper.envelopeRaw = wrapper.envelopeRaw.replace(
      'passphrase',
      'keyring   ',
    );
    await writeFile(`${path}.bak`, JSON.stringify(wrapper), { mode: 0o600 });
    await unlink(path);
    await expect(make().restoreFromBackup('RESTORE')).rejects.toMatchObject({
      code: 'backup-invalid',
    });
    await expect(access(path)).rejects.toBeTruthy();
    expect((await stat(`${path}.bak`)).isFile()).toBe(true);
  });

  it('lỗi đọc file chính (là thư mục): báo lỗi rõ, không tự khôi phục từ backup', async () => {
    const { dir, make } = await tempVault();
    const path = join(dir, 'vault-as-dir');
    await mkdir(path);
    await writeFile(`${path}.bak`, 'stale-backup');
    const vault = new AgentVault({
      path,
      keyring: new FakeKeyring(),
      env: {},
      kdfParams: TEST_KDF,
      allowWeakKdfForTests: true,
    });
    await expect(vault.unlock(pw('whatever-pass-1'))).rejects.toBeInstanceOf(
      VaultError,
    );
    expect((await stat(path)).isDirectory()).toBe(true);
    expect(await readFile(`${path}.bak`, 'utf8')).toBe('stale-backup');
    expect(make).toBeDefined();
  });
});

describe('PA-068 review I1/I4/M2: secret-file realpath, keyring pin, envelope validate', () => {
  it('secret-file quá lớn bị chặn kích thước; qua symlinked dir vẫn xét đích thật', async () => {
    const { dir } = await tempVault();
    const secret = await writeSecretFile(dir);
    const big = join(dir, 'big.key');
    await writeFile(big, Buffer.alloc(8192, 65), { mode: 0o600 });
    await chmod(big, 0o600);
    await expect(readSecretFileKey(big)).rejects.toMatchObject({
      code: 'secret-file-invalid',
    });
    const linkDir = join(dir, 'linkdir');
    await symlink(dir, linkDir);
    expect(await readSecretFileKey(join(linkDir, 'secret.key'))).toEqual(
      secret.bytes,
    );
    await chmod(secret.path, 0o644);
    await expect(
      readSecretFileKey(join(linkDir, 'secret.key')),
    ).rejects.toMatchObject({ code: 'secret-file-permissions' });
  });

  it('CREDENTIALS_DIRECTORY là symlink: vùng cho phép xét sau realpath cả hai phía', async () => {
    const { dir } = await tempVault();
    const secret = await writeSecretFile(dir, 'ponta_vault_key');
    await chmod(secret.path, 0o444);
    // Point the env dir at a symlinked path whose realpath is `dir`.
    const holder = await mkdtemp(join(tmpdir(), 'ponta-creds-'));
    const link = join(holder, 'creds');
    await symlink(dir, link);
    const key = await readSecretFileKey(join(link, 'ponta_vault_key'), {
      env: { CREDENTIALS_DIRECTORY: link },
    });
    expect(key).toEqual(secret.bytes);
  });

  it('envelope keyring bị sửa service/account: từ chối và không truy vấn account của kẻ tấn công', async () => {
    const { vault, make, path, keyring } = await tempVault();
    await vault.create({ mode: 'keyring' });
    vault.lock();
    const envelope = JSON.parse(await readFile(path, 'utf8'));
    expect(envelope.keyring).toEqual({
      service: 'ponta-agent-vault',
      account: `vault-${envelope.vaultId}`,
    });
    envelope.keyring.account = 'vault-attacker-controlled';
    await writeFile(path, JSON.stringify(envelope));
    keyring.getCalls = [];
    await expect(make().unlock({ mode: 'keyring' })).rejects.toMatchObject({
      code: 'vault-corrupt',
    });
    expect(keyring.getCalls.join(' ')).not.toContain('attacker');
  });

  it('envelope sai hình dạng bị từ chối: field thừa, kdf/keyring không khớp mode, salt ngắn, nonce sai', async () => {
    const cases: Array<
      // biome-ignore lint/suspicious/noExplicitAny: mutate envelope JSON tùy ý trong test
      (e: Record<string, any>) => void
    > = [
      (e) => {
        e.extraField = true;
      },
      (e) => {
        e.keyring = {
          service: 'ponta-agent-vault',
          account: `vault-${e.vaultId}`,
        };
      },
      (e) => {
        e.kdf.salt = Buffer.alloc(8).toString('base64');
      },
      (e) => {
        e.wrap.nonce = Buffer.alloc(8).toString('base64');
      },
      (e) => {
        e.vaultId = 'not-a-uuid';
      },
      (e) => {
        e.generation = 0;
      },
    ];
    for (const mutate of cases) {
      const { vault, make, path } = await tempVault();
      await vault.create(pw('shape-password-1'));
      vault.lock();
      const envelope = JSON.parse(await readFile(path, 'utf8'));
      mutate(envelope);
      await writeFile(path, JSON.stringify(envelope));
      await expect(make().unlock(pw('shape-password-1'))).rejects.toMatchObject(
        {
          code: 'vault-corrupt',
        },
      );
    }
  });
});

describe('PA-068 review I8/I9/M3/M6: lock, probe, passphrase, session', () => {
  it('lockfile của tiến trình đang sống: create/migrate bị vault-busy, không cướp lock', async () => {
    const { vault, make, path } = await tempVault();
    await writeFile(
      `${path}.lock`,
      JSON.stringify({
        pid: process.pid,
        token: 'other-owner',
        createdAt: new Date().toISOString(),
      }),
      { mode: 0o600 },
    );
    await expect(make().create(pw('busy-password-11'))).rejects.toMatchObject({
      code: 'vault-busy',
    });
    await expect(access(path)).rejects.toBeTruthy();
    expect(await readFile(`${path}.lock`, 'utf8')).toContain('other-owner');
    await unlink(`${path}.lock`);
    await vault.create(pw('busy-password-11'));
    vault.lock();
    await writeFile(
      `${path}.lock`,
      JSON.stringify({
        pid: process.pid,
        token: 'other-owner',
        createdAt: new Date().toISOString(),
      }),
      { mode: 0o600 },
    );
    const before = await readFile(path);
    await expect(
      make().migrate(pw('busy-password-11'), { mode: 'keyring' }),
    ).rejects.toMatchObject({ code: 'vault-busy' });
    expect(await readFile(path)).toEqual(before);
  });

  it('lock stale (pid đã chết + quá hạn): thu hồi an toàn và dọn lock sau khi xong', async () => {
    const { make, path } = await tempVault({ lockStaleMs: 0 });
    const dead = spawnSync(process.execPath, ['-e', '']);
    expect(typeof dead.pid).toBe('number');
    await writeFile(
      `${path}.lock`,
      JSON.stringify({
        pid: dead.pid,
        token: 'stale-owner',
        createdAt: new Date(Date.now() - 60_000).toISOString(),
      }),
      { mode: 0o600 },
    );
    const old = new Date(Date.now() - 60_000);
    await utimes(`${path}.lock`, old, old);
    await make().create(pw('stale-lock-pass-1'));
    await expect(access(`${path}.lock`)).rejects.toBeTruthy();
  });

  it('probe keyring thật: ghi-đọc-xóa entry ngẫu nhiên, cleanup cả khi đọc sai/lỗi', async () => {
    const store = new Map<string, Uint8Array>();
    const accounts: string[] = [];
    let corruptRead = false;
    const adapter = new RealKeyringAdapter(async (_service, account) => {
      accounts.push(account);
      return {
        getSecret: () => {
          const value = store.get(account);
          if (!value) return null;
          return corruptRead ? new Uint8Array(32).fill(9) : value;
        },
        setSecret: (secret: Uint8Array) => {
          store.set(account, new Uint8Array(secret));
        },
        deleteCredential: () => store.delete(account),
      };
    });
    expect(await adapter.probe()).toEqual({
      available: true,
      category: 'available',
    });
    expect(store.size).toBe(0);
    corruptRead = true;
    const failed = await adapter.probe();
    expect(failed.available).toBe(false);
    expect(store.size).toBe(0);
    expect(accounts[0]).not.toBe(accounts[3]);
    expect(accounts[0]).toMatch(/^probe-/);
  });

  it('passphrase tối thiểu 12 byte khi tạo/đổi; unlock vault cũ không bị chặn bởi chính sách mới', async () => {
    const { vault, make } = await tempVault();
    await expect(vault.create(pw('12345678901'))).rejects.toMatchObject({
      code: 'invalid-input',
    });
    await vault.create(pw('123456789012'));
    await expect(
      vault.changePassword(
        new TextEncoder().encode('123456789012'),
        new TextEncoder().encode('short-pass1'),
      ),
    ).rejects.toMatchObject({ code: 'invalid-input' });
    vault.lock();
    await make().unlock(pw('123456789012'));
  });

  it('unlock thất bại khóa session cũ; create/migrate/change-password thành công cũng khóa session cũ', async () => {
    const { vault, make } = await tempVault();
    const session = await vault.create(pw('session-pass-111'));
    await expect(vault.unlock(pw('session-pass-xxx'))).rejects.toMatchObject({
      code: 'unlock-failed',
    });
    expect(vault.locked).toBe(true);
    expect(session.locked).toBe(true);

    const session2 = await vault.unlock(pw('session-pass-111'));
    await expect(make().create(pw('session-pass-222'))).rejects.toBeInstanceOf(
      VaultError,
    );
    // The other instance failing must not touch this session; a mutating
    // attempt on the same instance locks it first.
    expect(session2.locked).toBe(false);
    await vault.changePassword(
      new TextEncoder().encode('session-pass-111'),
      new TextEncoder().encode('session-pass-222'),
    );
    expect(vault.locked).toBe(true);
    expect(session2.locked).toBe(true);

    const session3 = await vault.unlock(pw('session-pass-222'));
    await vault.migrate(pw('session-pass-222'), { mode: 'keyring' });
    expect(vault.locked).toBe(true);
    expect(session3.locked).toBe(true);
  });

  it('verifyCredential xác thực mà không tạo session', async () => {
    const { vault, make } = await tempVault();
    await vault.create(pw('verify-pass-1111'));
    vault.lock();
    const checker = make();
    await checker.verifyCredential(pw('verify-pass-1111'));
    expect(checker.locked).toBe(true);
    await expect(
      checker.verifyCredential(pw('verify-pass-xxxx')),
    ).rejects.toMatchObject({ code: 'unlock-failed' });
    expect(checker.locked).toBe(true);
  });

  it('đường dẫn vault mặc định trên Windows dùng APPDATA', () => {
    expect(
      defaultVaultPath(
        { APPDATA: 'C:\\Users\\test\\AppData\\Roaming' },
        'win32',
      ),
    ).toContain('ponta-agent');
    expect(defaultVaultPath({ XDG_DATA_HOME: '/xdg' }, 'linux')).toBe(
      '/xdg/ponta-agent/vault.json',
    );
  });
});
