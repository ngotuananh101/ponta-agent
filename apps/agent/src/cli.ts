#!/usr/bin/env node
import { createInterface } from 'node:readline';
import { pathToFileURL } from 'node:url';
import {
  fingerprintForPublicKey,
  initSecureTransport,
} from '@ponta/secure-transport';
import { VaultError } from './vault/errors.js';
import { type KeyringAdapter, RealKeyringAdapter } from './vault/keyring.js';
import type { Credential, KdfParams, VaultMode } from './vault/types.js';
import {
  AgentVault,
  defaultVaultPath,
  type VaultSession,
} from './vault/vault.js';

export interface CliIo {
  env: Record<string, string | undefined>;
  write: (line: string) => void;
  writeError: (line: string) => void;
  promptLine: (label: string) => Promise<string>;
  promptHidden: (label: string) => Promise<string>;
  keyring?: KeyringAdapter;
  isInteractive: boolean;
  /** Chỉ dùng trong test. */
  kdfParams?: KdfParams;
  allowWeakKdfForTests?: boolean;
}

const MODES: VaultMode[] = ['keyring', 'passphrase', 'secret-file'];
const SECRET_FLAGS = [
  '--password',
  '--passphrase',
  '--secret',
  '--token',
  '--key',
];

const HELP = [
  'ponta-agent — prototype PA-068 (Agent vault + CLI)',
  '',
  '  ponta-agent setup [--mode keyring|passphrase|secret-file] [--non-interactive] [--vault <path>]',
  '  ponta-agent vault status|unlock|lock|change-password|migrate --to <mode>|restore-backup [--vault <path>]',
  '',
  'Biến môi trường: PONTA_VAULT_PATH, PONTA_VAULT_MODE, PONTA_VAULT_SECRET_FILE (chỉ đường dẫn).',
  'Passphrase/secret không bao giờ nhận qua argv.',
].join('\n');

interface ParsedArgs {
  command: string[];
  mode?: VaultMode;
  to?: VaultMode;
  vaultPath?: string;
  nonInteractive: boolean;
  help: boolean;
}

function parseArgs(argv: string[]): ParsedArgs {
  for (const arg of argv) {
    const flag = arg.split('=')[0];
    if (SECRET_FLAGS.includes(flag)) {
      throw new VaultError(
        'invalid-input',
        'Không nhận passphrase/secret qua argv. Dùng prompt ẩn hoặc secret-file qua biến môi trường đường dẫn.',
      );
    }
  }
  const parsed: ParsedArgs = {
    command: [],
    nonInteractive: false,
    help: false,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--help' || arg === '-h') parsed.help = true;
    else if (arg === '--non-interactive') parsed.nonInteractive = true;
    else if (arg === '--mode' || arg === '--to' || arg === '--vault') {
      const value = argv[i + 1];
      if (!value)
        throw new VaultError(
          'invalid-input',
          'Thiếu giá trị cho tùy chọn đã chỉ định.',
        );
      i += 1;
      if (arg === '--vault') parsed.vaultPath = value;
      else {
        if (!MODES.includes(value as VaultMode)) {
          // Không echo giá trị người dùng nhập: nó có thể là secret dán nhầm.
          throw new VaultError(
            'invalid-input',
            'Mode không hợp lệ. Chỉ chấp nhận keyring, passphrase hoặc secret-file.',
          );
        }
        if (arg === '--mode') parsed.mode = value as VaultMode;
        else parsed.to = value as VaultMode;
      }
    } else if (arg.startsWith('--')) {
      throw new VaultError('invalid-input', 'Tùy chọn không rõ.');
    } else parsed.command.push(arg);
  }
  return parsed;
}

function makeVault(io: CliIo, parsed: ParsedArgs): AgentVault {
  return new AgentVault({
    path: parsed.vaultPath ?? defaultVaultPath(io.env),
    keyring: io.keyring ?? new RealKeyringAdapter(),
    env: io.env,
    kdfParams: io.kdfParams,
    allowWeakKdfForTests: io.allowWeakKdfForTests,
  });
}

async function promptPassphraseWithConfirm(
  io: CliIo,
  label: string,
): Promise<Uint8Array> {
  const first = await io.promptHidden(label);
  const second = await io.promptHidden('Nhập lại passphrase để xác nhận: ');
  if (first !== second) {
    throw new VaultError(
      'invalid-input',
      'Passphrase xác nhận không khớp; chưa tạo/thay đổi vault.',
    );
  }
  return new TextEncoder().encode(first);
}

async function credentialForNewMode(
  io: CliIo,
  mode: VaultMode,
): Promise<Credential> {
  if (mode === 'keyring') return { mode };
  if (mode === 'secret-file') {
    if (io.env.PONTA_VAULT_SECRET_FILE || io.env.CREDENTIALS_DIRECTORY) {
      return { mode };
    }
    if (!io.isInteractive) return { mode };
    const secretFilePath = (
      await io.promptLine(
        'Đường dẫn secret-file (chỉ path, không dán secret): ',
      )
    ).trim();
    return { mode, secretFilePath };
  }
  return {
    mode,
    password: await promptPassphraseWithConfirm(
      io,
      'Đặt passphrase cho vault (tối thiểu 12 ký tự): ',
    ),
  };
}

async function credentialForExistingMode(
  io: CliIo,
  mode: VaultMode,
): Promise<Credential> {
  if (mode === 'passphrase') {
    const password = await io.promptHidden('Passphrase của vault: ');
    return { mode, password: new TextEncoder().encode(password) };
  }
  return { mode };
}

function cloneCredential(credential: Credential): Credential {
  return credential.mode === 'passphrase'
    ? { mode: 'passphrase', password: new Uint8Array(credential.password) }
    : { ...credential };
}

async function setup(io: CliIo, parsed: ParsedArgs): Promise<number> {
  const vault = makeVault(io, parsed);
  const status = await vault.status();
  if (status.exists) {
    if (status.corrupt) {
      throw new VaultError(
        'vault-corrupt',
        'File vault hiện tại hỏng/không đọc được (corrupt) và không tự khôi phục. Dùng vault restore-backup với xác nhận explicit nếu có backup hợp lệ, hoặc xử lý file thủ công.',
      );
    }
    io.write(
      `Vault đã tồn tại (mode=${status.mode}, LOCKED). Không ghi đè identity.`,
    );
    return 0;
  }
  if (status.backupAvailable) {
    throw new VaultError(
      'vault-exists',
      'File vault chính không còn nhưng vẫn có backup; không tạo identity mới. Dùng vault restore-backup với xác nhận explicit, hoặc tự lưu trữ/xóa backup trước.',
    );
  }
  let mode = parsed.mode;
  let autoSelectedKeyring = false;
  if (!mode && io.env.PONTA_VAULT_MODE) {
    if (!MODES.includes(io.env.PONTA_VAULT_MODE as VaultMode)) {
      throw new VaultError('invalid-input', 'PONTA_VAULT_MODE không hợp lệ.');
    }
    mode = io.env.PONTA_VAULT_MODE as VaultMode;
  }
  if (!mode) {
    const keyring = io.keyring ?? new RealKeyringAdapter();
    const probe = await keyring.probe();
    if (probe.available) {
      mode = 'keyring';
      autoSelectedKeyring = true;
      io.write(
        'Keyring hệ điều hành khả dụng (probe ghi-đọc-xóa entry ngẫu nhiên, đã cleanup): ưu tiên mode keyring.',
      );
    } else if (parsed.nonInteractive || !io.isInteractive) {
      throw new VaultError(
        'keyring-unavailable',
        `Keyring không khả dụng (${probe.category}) và đang non-interactive: chỉ định --mode passphrase (cần terminal) hoặc PONTA_VAULT_MODE=secret-file kèm PONTA_VAULT_SECRET_FILE.`,
      );
    } else {
      io.write(
        `Keyring không khả dụng (${probe.category}). Đề xuất mode passphrase; hoặc chọn secret-file nếu máy này chạy Docker/systemd.`,
      );
      const answer = (
        await io.promptLine('Chọn mode [passphrase/secret-file]: ')
      )
        .trim()
        .toLowerCase();
      if (answer === 'secret-file') mode = 'secret-file';
      else if (answer === 'passphrase' || answer === '') mode = 'passphrase';
      else
        throw new VaultError(
          'invalid-input',
          'Mode không hợp lệ. Chỉ chấp nhận passphrase hoặc secret-file.',
        );
    }
  }
  if (mode === 'passphrase' && (parsed.nonInteractive || !io.isInteractive)) {
    throw new VaultError(
      'invalid-input',
      'Mode passphrase cần terminal tương tác để nhập ẩn; không nhận passphrase qua argv/env.',
    );
  }
  let session: VaultSession;
  try {
    const credential = await credentialForNewMode(io, mode);
    session = await vault.create(credential);
  } catch (error) {
    // Keyring được tự chọn nhờ probe nhưng tạo vault vẫn fail vì keyring:
    // đề xuất lại mode khác và chỉ chuyển khi người dùng xác nhận rõ.
    // Mode do người dùng chỉ định tường minh thì fail thẳng, không tự đổi.
    const keyringFailure =
      error instanceof VaultError && error.code.startsWith('keyring-');
    if (
      !autoSelectedKeyring ||
      !keyringFailure ||
      parsed.nonInteractive ||
      !io.isInteractive ||
      (await vault.status()).exists
    ) {
      throw error;
    }
    io.writeError(
      `Tạo vault bằng keyring thất bại [${(error as VaultError).code}]. Không tự chuyển mode.`,
    );
    const answer = (
      await io.promptLine(
        'Chuyển sang mode nào? [passphrase/secret-file, để trống để hủy]: ',
      )
    )
      .trim()
      .toLowerCase();
    if (answer !== 'passphrase' && answer !== 'secret-file') {
      throw error;
    }
    mode = answer;
    const credential = await credentialForNewMode(io, mode);
    session = await vault.create(credential);
  }
  await initSecureTransport();
  const fingerprint = fingerprintForPublicKey(session.identityPublicKey());
  io.write(
    `Đã tạo vault mode=${mode} tại ${vault.path}. Identity fingerprint: ${fingerprint}`,
  );
  vault.lock();
  io.write(
    'Vault đã LOCKED sau setup (prototype process-local, chưa có daemon IPC — PA-067).',
  );
  return 0;
}

async function vaultCommand(io: CliIo, parsed: ParsedArgs): Promise<number> {
  const sub = parsed.command[1];
  const vault = makeVault(io, parsed);
  if (sub === 'status') {
    const status = await vault.status();
    if (!status.exists) {
      io.write(
        status.backupAvailable
          ? 'Chưa có file vault chính nhưng có backup; không tự khôi phục. Dùng: ponta-agent vault restore-backup (cần xác nhận explicit).'
          : 'Chưa có vault. Chạy: ponta-agent setup',
      );
    } else if (status.corrupt) {
      io.write(
        `Vault corrupt: file chính hỏng/không đọc được, trạng thái=LOCKED, không tự khôi phục${status.backupAvailable ? '; có backup, dùng vault restore-backup với xác nhận explicit nếu chủ máy quyết định' : ''}.`,
      );
    } else
      io.write(
        `Vault mode=${status.mode} version=${status.version} trạng thái=LOCKED`,
      );
    return 0;
  }
  if (sub === 'restore-backup') {
    const answer = await io.promptLine(
      'Khôi phục backup có thể hồi sinh credential/mode cũ. Gõ đúng RESTORE để xác nhận: ',
    );
    const warnings = await vault.restoreFromBackup(answer.trim());
    io.write('Đã khôi phục vault từ backup; vault vẫn LOCKED.');
    for (const warning of warnings) io.writeError(`Cảnh báo: ${warning}`);
    return 0;
  }
  if (sub === 'lock') {
    vault.lock();
    io.write(
      'Vault LOCKED. Prototype chưa có daemon IPC (PA-067) nên mỗi tiến trình CLI bắt đầu ở trạng thái LOCKED.',
    );
    return 0;
  }
  if (sub === 'unlock') {
    const status = await vault.status();
    if (!status.exists || !status.mode) {
      throw new VaultError(
        'vault-missing',
        'Chưa có vault. Chạy: ponta-agent setup',
      );
    }
    const session = await vault.unlock(
      await credentialForExistingMode(io, status.mode),
    );
    await initSecureTransport();
    const fingerprint = fingerprintForPublicKey(session.identityPublicKey());
    io.write(
      `Mở khóa thành công trong tiến trình này. Identity fingerprint: ${fingerprint}`,
    );
    io.write(
      'Giới hạn prototype: trạng thái unlocked chỉ sống trong process-local này, không giữ xuyên process và chưa có daemon IPC (PA-067). Khóa lại ngay khi lệnh kết thúc.',
    );
    vault.lock();
    return 0;
  }
  if (sub === 'change-password') {
    const status = await vault.status();
    if (status.mode !== 'passphrase') {
      throw new VaultError(
        'mode-mismatch',
        'Chỉ vault passphrase mới đổi password được.',
      );
    }
    const oldPassword = new TextEncoder().encode(
      await io.promptHidden('Passphrase hiện tại: '),
    );
    // Xác thực passphrase cũ trước khi hỏi passphrase mới.
    await vault.verifyCredential({
      mode: 'passphrase',
      password: new Uint8Array(oldPassword),
    });
    const newPassword = await promptPassphraseWithConfirm(
      io,
      'Passphrase mới (tối thiểu 12 ký tự): ',
    );
    const warnings = await vault.changePassword(oldPassword, newPassword);
    io.write('Đã đổi passphrase; DEK và identity giữ nguyên.');
    for (const warning of warnings) io.writeError(`Cảnh báo: ${warning}`);
    return 0;
  }
  if (sub === 'migrate') {
    if (!parsed.to) {
      throw new VaultError(
        'invalid-input',
        'Thiếu --to <keyring|passphrase|secret-file>.',
      );
    }
    const status = await vault.status();
    if (!status.exists || !status.mode) {
      throw new VaultError(
        'vault-missing',
        'Chưa có vault. Chạy: ponta-agent setup',
      );
    }
    const current = await credentialForExistingMode(io, status.mode);
    // Xác thực credential hiện tại trước khi hỏi credential đích.
    await vault.verifyCredential(cloneCredential(current));
    const target = await credentialForNewMode(io, parsed.to);
    const result = await vault.migrate(current, target);
    io.write(
      `Đã migrate vault ${result.from} -> ${result.to}; DEK và identity giữ nguyên.`,
    );
    for (const warning of result.warnings)
      io.writeError(`Cảnh báo: ${warning}`);
    return 0;
  }
  throw new VaultError('invalid-input', 'Lệnh vault không rõ hoặc bị thiếu.');
}

export async function runCli(argv: string[], io: CliIo): Promise<number> {
  try {
    const parsed = parseArgs(argv);
    if (parsed.help || parsed.command.length === 0) {
      io.write(HELP);
      return parsed.help ? 0 : 1;
    }
    if (parsed.command[0] === 'setup') return await setup(io, parsed);
    if (parsed.command[0] === 'vault') return await vaultCommand(io, parsed);
    throw new VaultError('invalid-input', 'Lệnh không rõ.');
  } catch (error) {
    if (error instanceof VaultError)
      io.writeError(`Lỗi [${error.code}]: ${error.message}`);
    else io.writeError('Lỗi không xác định; vault vẫn LOCKED.');
    return 1;
  }
}

interface HiddenPromptInput {
  isTTY?: boolean;
  setRawMode?: (mode: boolean) => void;
  resume: () => void;
  pause: () => void;
  setEncoding: (encoding: BufferEncoding) => unknown;
  on: (event: string, listener: (chunk: string) => void) => void;
  off: (event: string, listener: (chunk: string) => void) => void;
}

/**
 * Prompt ẩn trên TTY: tắt echo bằng raw mode, không ghi password ra màn
 * hình/log. Ctrl-C (\u0003) và Ctrl-D (\u0004) đều hủy rõ ràng và khôi
 * phục terminal; EOF của stdin cũng hủy thay vì treo.
 */
export function promptHiddenTty(
  label: string,
  stdin: HiddenPromptInput = process.stdin,
  stdout: { write: (chunk: string) => unknown } = process.stdout,
): Promise<string> {
  return new Promise((resolve, reject) => {
    if (!stdin.isTTY || !stdin.setRawMode) {
      reject(
        new VaultError(
          'invalid-input',
          'Cần terminal tương tác để nhập passphrase ẩn; không đọc passphrase từ pipe/argv/env.',
        ),
      );
      return;
    }
    const setRawMode = stdin.setRawMode.bind(stdin);
    stdout.write(label);
    setRawMode(true);
    stdin.resume();
    stdin.setEncoding('utf8');
    let value = '';
    let settled = false;
    const cleanup = () => {
      stdin.off('data', onData);
      stdin.off('end', onEnd);
      setRawMode(false);
      stdin.pause();
      stdout.write('\n');
    };
    const finish = (action: () => void) => {
      if (settled) return;
      settled = true;
      cleanup();
      action();
    };
    const onEnd = () => {
      finish(() =>
        reject(new VaultError('invalid-input', 'Đã hủy nhập passphrase.')),
      );
    };
    const onData = (chunk: string) => {
      for (const char of chunk) {
        if (char === '\n' || char === '\r') {
          finish(() => resolve(value));
          return;
        }
        if (char === '\u0003' || char === '\u0004') {
          finish(() =>
            reject(new VaultError('invalid-input', 'Đã hủy nhập passphrase.')),
          );
          return;
        }
        if (char === '\u007f' || char === '\b') value = value.slice(0, -1);
        else value += char;
      }
    };
    stdin.on('data', onData);
    stdin.on('end', onEnd);
  });
}

/**
 * Prompt một dòng; EOF (Ctrl-D) hoặc Ctrl-C trước khi trả lời thì hủy rõ
 * ràng thay vì treo hoặc trả chuỗi rỗng như một lựa chọn mặc định.
 */
export function promptLineTty(
  label: string,
  input: NodeJS.ReadableStream = process.stdin,
  output: NodeJS.WritableStream = process.stdout,
): Promise<string> {
  const rl = createInterface({ input, output });
  return new Promise((resolve, reject) => {
    let settled = false;
    rl.on('SIGINT', () => {
      if (settled) return;
      settled = true;
      rl.close();
      reject(new VaultError('invalid-input', 'Đã hủy nhập.'));
    });
    rl.on('close', () => {
      if (settled) return;
      settled = true;
      reject(new VaultError('invalid-input', 'Đã hủy nhập.'));
    });
    rl.question(label, (answer) => {
      if (settled) return;
      settled = true;
      rl.close();
      resolve(answer);
    });
  });
}

const isMain =
  process.argv[1] !== undefined &&
  import.meta.url === pathToFileURL(process.argv[1]).href;
if (isMain) {
  const io: CliIo = {
    env: process.env,
    write: (line) => process.stdout.write(`${line}\n`),
    writeError: (line) => process.stderr.write(`${line}\n`),
    promptLine: promptLineTty,
    promptHidden: promptHiddenTty,
    isInteractive: Boolean(process.stdin.isTTY),
  };
  process.exitCode = await runCli(process.argv.slice(2), io);
}
