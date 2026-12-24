import { EventEmitter } from 'node:events';
import { access, chmod, mkdtemp, readFile, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { PassThrough } from 'node:stream';
import {
  fingerprintForPublicKey,
  initSecureTransport,
} from '@ponta/secure-transport';
import { describe, expect, it } from 'vitest';
import { type CliIo, promptHiddenTty, promptLineTty, runCli } from './cli.js';
import { AgentVault, type KeyringAdapter } from './index.js';
import { classifyKeyringError } from './vault/keyring.js';

const TEST_KDF = { opsLimit: 1, memLimit: 32 * 1024 };

class FakeKeyring implements KeyringAdapter {
  store = new Map<string, Uint8Array>();
  available = true;
  failVaultSet = false;
  probeAccounts: string[] = [];
  async get(service: string, account: string) {
    if (!this.available)
      throw new Error('org.freedesktop.secrets unavailable headless');
    const value = this.store.get(`${service}/${account}`);
    return value ? new Uint8Array(value) : null;
  }
  async set(service: string, account: string, secret: Uint8Array) {
    if (!this.available)
      throw new Error('org.freedesktop.secrets unavailable headless');
    if (this.failVaultSet && account.startsWith('vault-'))
      throw new Error('org.freedesktop.secrets unavailable headless');
    this.store.set(`${service}/${account}`, new Uint8Array(secret));
  }
  async delete(service: string, account: string) {
    return this.store.delete(`${service}/${account}`);
  }
  async probe() {
    const account = `probe-${Math.random().toString(36).slice(2)}-${Date.now()}`;
    this.probeAccounts.push(account);
    try {
      await this.set('ponta-agent-vault', account, new Uint8Array(32).fill(3));
      const readBack = await this.get('ponta-agent-vault', account);
      if (readBack?.length !== 32)
        return { available: false, category: 'generic' as const };
      return { available: true, category: 'available' as const };
    } catch (error) {
      return {
        available: false,
        category: classifyKeyringError(error),
      };
    } finally {
      await this.delete('ponta-agent-vault', account).catch(() => false);
    }
  }
}

async function harness(
  options: {
    keyringAvailable?: boolean;
    answers?: string[];
    hidden?: string[];
  } = {},
) {
  const dir = await mkdtemp(join(tmpdir(), 'ponta-cli-test-'));
  const vaultPath = join(dir, 'vault.json');
  const keyring = new FakeKeyring();
  keyring.available = options.keyringAvailable ?? true;
  const out: string[] = [];
  const err: string[] = [];
  const answers = [...(options.answers ?? [])];
  const hidden = [...(options.hidden ?? [])];
  const io: CliIo = {
    env: { PONTA_VAULT_PATH: vaultPath },
    keyring,
    isInteractive: true,
    kdfParams: TEST_KDF,
    allowWeakKdfForTests: true,
    write: (line) => out.push(line),
    writeError: (line) => err.push(line),
    promptLine: async () => answers.shift() ?? '',
    promptHidden: async () => hidden.shift() ?? '',
  };
  return { dir, vaultPath, keyring, out, err, io, answers, hidden };
}

describe('CLI prototype', () => {
  it('setup tự phát hiện keyring khả dụng và ưu tiên keyring (probe ghi-đọc-xóa, không để lại entry)', async () => {
    const { io, out, keyring } = await harness();
    expect(await runCli(['setup'], io)).toBe(0);
    expect(out.join('\n')).toContain('keyring');
    expect(keyring.store.size).toBe(1); // chỉ KEK của vault thật; probe đã cleanup
    expect(keyring.probeAccounts).toHaveLength(1);
    expect(await runCli(['vault', 'status'], io)).toBe(0);
    expect(out.join('\n')).toContain('LOCKED');
  });

  it('setup không có keyring: đề xuất passphrase, hidden input + confirm', async () => {
    const { io, out, vaultPath } = await harness({
      keyringAvailable: false,
      answers: ['passphrase'],
      hidden: ['cli-passphrase-123', 'cli-passphrase-123'],
    });
    expect(await runCli(['setup'], io)).toBe(0);
    expect(out.join('\n')).toContain('passphrase');
    const raw = await readFile(vaultPath, 'utf8');
    expect(raw).not.toContain('cli-passphrase-123');
    expect(JSON.parse(raw).mode).toBe('passphrase');
  });

  it('setup passphrase confirm không khớp thì lỗi, không tạo vault', async () => {
    const { io, err } = await harness({
      keyringAvailable: false,
      answers: ['passphrase'],
      hidden: ['cli-passphrase-123', 'different-passphrase'],
    });
    expect(await runCli(['setup'], io)).toBe(1);
    expect(err.join('\n')).toContain('không khớp');
    expect(await runCli(['vault', 'status'], io)).toBe(0);
  });

  it('setup non-interactive secret-file qua env path, secret không qua argv', async () => {
    const { io, dir, vaultPath } = await harness();
    const key = new Uint8Array(32).map((_, i) => (i * 13 + 5) % 251);
    const secretPath = join(dir, 'secret.key');
    await writeFile(secretPath, Buffer.from(key).toString('base64'), {
      mode: 0o600,
    });
    await chmod(secretPath, 0o600);
    io.isInteractive = false;
    io.env.PONTA_VAULT_MODE = 'secret-file';
    io.env.PONTA_VAULT_SECRET_FILE = secretPath;
    expect(await runCli(['setup', '--non-interactive'], io)).toBe(0);
    expect(JSON.parse(await readFile(vaultPath, 'utf8')).mode).toBe(
      'secret-file',
    );
    expect(await runCli(['vault', 'unlock'], io)).toBe(0);
  });

  it('reject secret qua argv', async () => {
    const { io, err } = await harness();
    expect(await runCli(['setup', '--password', 'hunter2'], io)).toBe(1);
    expect(err.join('\n')).not.toContain('hunter2');
    expect(await runCli(['vault', 'unlock', '--secret=hunter2'], io)).toBe(1);
  });

  it('vault unlock ghi rõ giới hạn process-local, lock/status tối thiểu', async () => {
    const { io, out } = await harness({
      keyringAvailable: false,
      answers: ['passphrase'],
      hidden: [
        'unlock-passphrase-1',
        'unlock-passphrase-1',
        'unlock-passphrase-1',
      ],
    });
    expect(await runCli(['setup'], io)).toBe(0);
    expect(await runCli(['vault', 'unlock'], io)).toBe(0);
    const text = out.join('\n');
    expect(text).toContain('process-local');
    expect(text).toContain('PA-067');
    expect(text).not.toContain('unlock-passphrase-1');
    expect(await runCli(['vault', 'lock'], io)).toBe(0);
  });

  it('vault change-password + migrate qua CLI', async () => {
    const { io, vaultPath } = await harness({
      keyringAvailable: true,
      hidden: [
        'first-passphrase-1',
        'first-passphrase-1',
        'first-passphrase-1',
        'second-passphrase-2',
        'second-passphrase-2',
        'second-passphrase-2',
      ],
    });
    expect(await runCli(['setup', '--mode', 'passphrase'], io)).toBe(0);
    expect(await runCli(['vault', 'change-password'], io)).toBe(0);
    expect(await runCli(['vault', 'migrate', '--to', 'keyring'], io)).toBe(0);
    expect(JSON.parse(await readFile(vaultPath, 'utf8')).mode).toBe('keyring');
  });

  it('lệnh không rõ / thiếu mode migrate trả lỗi rõ', async () => {
    const { io } = await harness();
    expect(await runCli(['bogus'], io)).toBe(1);
    expect(await runCli(['vault', 'migrate'], io)).toBe(1);
    expect(await runCli(['--help'], io)).toBe(0);
  });
});

describe('PA-068 review I5/I9/M3/M6: CLI fingerprint, argv, setup fallback, prompt', () => {
  it('fingerprint thật của @ponta/secure-transport, không phải hex cắt ngắn', async () => {
    const { io, out, vaultPath, keyring } = await harness();
    expect(await runCli(['setup'], io)).toBe(0);
    await initSecureTransport();
    const vault = new AgentVault({
      path: vaultPath,
      keyring,
      env: {},
      kdfParams: TEST_KDF,
      allowWeakKdfForTests: true,
    });
    const session = await vault.unlock({ mode: 'keyring' });
    const expected = fingerprintForPublicKey(session.identityPublicKey());
    expect(out.join('\n')).toContain(expected);
    expect(expected).toMatch(/^[0-9A-F]{4}(-[0-9A-F]{4}){15}$/);
  });

  it('lỗi CLI không echo argv/answer người dùng nhập', async () => {
    const marker = 'hunter2secretmarker';
    const { io, err } = await harness({ answers: [marker] });
    expect(await runCli(['setup', '--mode', marker], io)).toBe(1);
    expect(await runCli([marker], io)).toBe(1);
    expect(await runCli(['vault', marker], io)).toBe(1);
    expect(await runCli(['setup', `--${marker}`], io)).toBe(1);
    expect(await runCli(['vault', 'migrate', '--to', marker], io)).toBe(1);
    const unavailable = await harness({
      keyringAvailable: false,
      answers: [marker],
    });
    expect(await runCli(['setup'], unavailable.io)).toBe(1);
    expect(err.join('\n')).not.toContain(marker);
    expect(unavailable.err.join('\n')).not.toContain(marker);
  });

  it('setup keyring create thất bại: đề xuất lại và chỉ chuyển mode khi xác nhận rõ', async () => {
    const accepted = await harness({
      answers: ['passphrase'],
      hidden: ['fallback-passphrase-1', 'fallback-passphrase-1'],
    });
    accepted.keyring.failVaultSet = true;
    expect(await runCli(['setup'], accepted.io)).toBe(0);
    expect(JSON.parse(await readFile(accepted.vaultPath, 'utf8')).mode).toBe(
      'passphrase',
    );
    expect(accepted.out.join('\n') + accepted.err.join('\n')).toContain(
      'keyring',
    );

    const declined = await harness({ answers: [''] });
    declined.keyring.failVaultSet = true;
    expect(await runCli(['setup'], declined.io)).toBe(1);
    await expect(access(declined.vaultPath)).rejects.toBeTruthy();
  });

  it('change-password/migrate xác thực credential cũ trước khi hỏi credential mới', async () => {
    const change = await harness({
      hidden: [
        'old-passphrase-111',
        'old-passphrase-111',
        'wrong-passphrase-1',
      ],
    });
    expect(await runCli(['setup', '--mode', 'passphrase'], change.io)).toBe(0);
    expect(await runCli(['vault', 'change-password'], change.io)).toBe(1);
    expect(change.err.join('\n')).toContain('unlock-failed');
    expect(change.hidden).toHaveLength(0);

    const migrate = await harness({
      answers: ['/should/not/be/asked.key'],
      hidden: [
        'old-passphrase-111',
        'old-passphrase-111',
        'wrong-passphrase-1',
      ],
    });
    expect(await runCli(['setup', '--mode', 'passphrase'], migrate.io)).toBe(0);
    expect(
      await runCli(['vault', 'migrate', '--to', 'secret-file'], migrate.io),
    ).toBe(1);
    expect(migrate.err.join('\n')).toContain('unlock-failed');
    expect(migrate.answers).toHaveLength(1);
  });

  it('status vault corrupt báo rõ, không tự khôi phục; restore-backup cần xác nhận và backup hợp lệ', async () => {
    const { io, out, err, vaultPath } = await harness({
      answers: ['RESTORE'],
      hidden: ['status-passphrase-1', 'status-passphrase-1'],
    });
    expect(await runCli(['setup', '--mode', 'passphrase'], io)).toBe(0);
    await writeFile(vaultPath, '{"truncated":');
    await writeFile(`${vaultPath}.bak`, 'not-a-valid-backup');
    expect(await runCli(['vault', 'status'], io)).toBe(0);
    expect(out.join('\n').toLowerCase()).toContain('corrupt');
    expect(await readFile(vaultPath, 'utf8')).toBe('{"truncated":');
    expect(await runCli(['vault', 'restore-backup'], io)).toBe(1);
    expect(err.join('\n')).toContain('backup-invalid');
    expect(await readFile(vaultPath, 'utf8')).toBe('{"truncated":');
  });

  it('prompt ẩn xử lý Ctrl-C/Ctrl-D là hủy, backspace + Enter bình thường', async () => {
    const makeStdin = () => {
      const stdin = new EventEmitter() as EventEmitter & {
        isTTY: boolean;
        setRawMode: (mode: boolean) => void;
        resume: () => void;
        pause: () => void;
        setEncoding: (encoding: string) => void;
      };
      stdin.isTTY = true;
      stdin.setRawMode = () => undefined;
      stdin.resume = () => undefined;
      stdin.pause = () => undefined;
      stdin.setEncoding = () => undefined;
      return stdin;
    };
    const stdout = { write: () => true };
    for (const control of ['\u0003', '\u0004']) {
      const stdin = makeStdin();
      const pending = promptHiddenTty('Passphrase: ', stdin, stdout);
      stdin.emit('data', `abc${control}`);
      await expect(pending).rejects.toMatchObject({ code: 'invalid-input' });
    }
    const stdin = makeStdin();
    const pending = promptHiddenTty('Passphrase: ', stdin, stdout);
    stdin.emit('data', 'abc\u007fd\r');
    await expect(pending).resolves.toBe('abd');
  });

  it('prompt dòng gặp EOF (Ctrl-D) thì hủy thay vì treo', async () => {
    const input = new PassThrough();
    const output = new PassThrough();
    output.resume();
    const pending = promptLineTty('Chọn mode: ', input, output);
    input.end();
    await expect(pending).rejects.toMatchObject({ code: 'invalid-input' });
  });
});
