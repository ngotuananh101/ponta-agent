import { constants } from 'node:fs';
import { open, realpath } from 'node:fs/promises';
import { join } from 'node:path';
import { VaultError } from './errors.js';

export interface SecretFileOptions {
  /** uid kỳ vọng của chủ file; mặc định uid tiến trình. Tiêm trong test. */
  uid?: number;
  platform?: NodeJS.Platform;
  env?: Record<string, string | undefined>;
}

const CREDENTIAL_NAME = 'ponta_vault_key';
/** Khóa 256-bit dạng dài nhất là base64/hex + newline; chặn file phình bất thường. */
const MAX_SECRET_FILE_BYTES = 4096;

/**
 * Đường dẫn secret-file: PONTA_VAULT_SECRET_FILE (env chỉ chứa path, không
 * chứa secret), hoặc $CREDENTIALS_DIRECTORY/ponta_vault_key của systemd.
 * Docker secret thường được trỏ thẳng bằng PONTA_VAULT_SECRET_FILE=/run/secrets/...
 */
export function resolveSecretFilePath(
  explicitPath: string | undefined,
  env: Record<string, string | undefined>,
): string {
  if (explicitPath) return explicitPath;
  if (env.PONTA_VAULT_SECRET_FILE) return env.PONTA_VAULT_SECRET_FILE;
  if (env.CREDENTIALS_DIRECTORY)
    return join(env.CREDENTIALS_DIRECTORY, CREDENTIAL_NAME);
  throw new VaultError(
    'secret-file-missing',
    'Chưa cấu hình secret-file: đặt PONTA_VAULT_SECRET_FILE=<path> hoặc chạy dưới systemd với $CREDENTIALS_DIRECTORY. Vault vẫn LOCKED.',
  );
}

async function allowedSecretDirs(
  env: Record<string, string | undefined>,
): Promise<string[]> {
  const dirs = ['/run/secrets', '/run/credentials'];
  if (env.CREDENTIALS_DIRECTORY) dirs.push(env.CREDENTIALS_DIRECTORY);
  const resolved: string[] = [];
  for (const dir of dirs) {
    // Vùng cho phép cũng xét sau realpath: $CREDENTIALS_DIRECTORY có thể
    // đi qua symlink, và /run có thể là symlink tới /var/run.
    resolved.push(await realpath(dir).catch(() => dir));
  }
  return resolved;
}

function isInAllowedDir(resolvedPath: string, dirs: string[]): boolean {
  return dirs.some(
    (dir) => resolvedPath === dir || resolvedPath.startsWith(`${dir}/`),
  );
}

/**
 * Parse khóa đúng 256-bit: raw 32 byte, base64 chuẩn của 32 byte, hoặc hex
 * 64 ký tự. Chuỗi yếu/tùy ý (kể cả 32 ký tự ASCII in được) bị reject: raw
 * hợp lệ do CSPRNG sinh gần như không bao giờ toàn ký tự in được.
 */
export function parseSecretFileBytes(content: Uint8Array): Uint8Array {
  if (content.length > MAX_SECRET_FILE_BYTES) {
    throw new VaultError(
      'secret-file-invalid',
      'Secret-file quá lớn cho một khóa 256-bit. Vault vẫn LOCKED.',
    );
  }
  const text = Buffer.from(content).toString('utf8').trim();
  if (/^[0-9a-fA-F]{64}$/.test(text)) {
    return Uint8Array.from(Buffer.from(text, 'hex'));
  }
  if (/^[A-Za-z0-9+/]{43}=$/.test(text)) {
    const decoded = Buffer.from(text, 'base64');
    if (decoded.length === 32 && decoded.toString('base64') === text) {
      return Uint8Array.from(decoded);
    }
  }
  if (content.length === 32) {
    const allPrintable = content.every((byte) => byte >= 0x21 && byte <= 0x7e);
    if (!allPrintable) return new Uint8Array(content);
  }
  throw new VaultError(
    'secret-file-invalid',
    'Secret-file phải chứa khóa 256-bit dạng raw 32 byte, base64 hoặc hex của 32 byte. Chuỗi tùy ý/yếu bị từ chối; vault vẫn LOCKED.',
  );
}

/**
 * Đọc và kiểm tra secret-file:
 * - luôn realpath trước (kể cả symlink ở thành phần thư mục), rồi mới xét
 *   vùng Docker/systemd theo đích thật — symlink không còn là đường vòng
 *   qua kiểm tra quyền, và symlink tới file 0600 hợp lệ thì được phép;
 * - mở đích bằng O_NOFOLLOW (nơi nền tảng hỗ trợ) + O_NONBLOCK, fstat trên
 *   chính fd đó rồi đọc từ fd: không có cửa sổ TOCTOU giữa stat và read,
 *   FIFO/thiết bị không làm treo tiến trình;
 * - chặn kích thước tối đa trước và trong khi đọc;
 * - owner phải là uid tiến trình hoặc root; không group/other write;
 *   không group/other read, trừ vùng secret Docker/systemd (thường mount
 *   0444) — giới hạn còn lại: ai đọc được file trên cùng máy (hoặc root)
 *   thì mở được vault.
 * Windows: mode bits/uid không có ý nghĩa và O_NOFOLLOW không tồn tại, nên
 * chỉ kiểm tra realpath + file thường + kích thước; ACL của file/thư mục
 * do chủ máy tự siết (xem README). Thiếu/sai/không đọc được đều LOCKED với
 * lỗi rõ; không tự sinh khóa thay thế.
 */
export async function readSecretFileKey(
  path: string,
  options: SecretFileOptions = {},
): Promise<Uint8Array> {
  const env = options.env ?? process.env;
  const platform = options.platform ?? process.platform;

  let resolved: string;
  try {
    resolved = await realpath(path);
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    if (code === 'ELOOP') {
      throw new VaultError(
        'secret-file-symlink',
        'Secret-file là vòng lặp symlink. Vault vẫn LOCKED.',
      );
    }
    if (code === 'EACCES' || code === 'EPERM') {
      throw new VaultError(
        'secret-file-unreadable',
        'Không truy cập được secret-file. Vault vẫn LOCKED; không tự sinh khóa thay thế.',
      );
    }
    throw new VaultError(
      'secret-file-missing',
      'Không tìm thấy secret-file tại đường dẫn đã cấu hình. Vault vẫn LOCKED; không tự sinh khóa thay thế.',
    );
  }

  const flags =
    constants.O_RDONLY |
    (constants.O_NOFOLLOW ?? 0) |
    (constants.O_NONBLOCK ?? 0);
  let handle: Awaited<ReturnType<typeof open>>;
  try {
    handle = await open(resolved, flags);
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    if (code === 'ELOOP') {
      throw new VaultError(
        'secret-file-symlink',
        'Secret-file thay đổi thành symlink trong lúc mở nên bị từ chối. Vault vẫn LOCKED.',
      );
    }
    if (code === 'ENOENT') {
      throw new VaultError(
        'secret-file-missing',
        'Không tìm thấy secret-file tại đường dẫn đã cấu hình. Vault vẫn LOCKED; không tự sinh khóa thay thế.',
      );
    }
    throw new VaultError(
      'secret-file-unreadable',
      'Không đọc được secret-file. Vault vẫn LOCKED; không tự sinh khóa thay thế.',
    );
  }

  try {
    const info = await handle.stat();
    if (!info.isFile()) {
      throw new VaultError(
        'secret-file-invalid',
        'Secret-file không phải file thường. Vault vẫn LOCKED.',
      );
    }
    if (info.size > MAX_SECRET_FILE_BYTES) {
      throw new VaultError(
        'secret-file-invalid',
        'Secret-file quá lớn cho một khóa 256-bit. Vault vẫn LOCKED.',
      );
    }
    if (platform !== 'win32') {
      const uid = options.uid ?? process.getuid?.();
      if (uid !== undefined && info.uid !== uid && info.uid !== 0) {
        throw new VaultError(
          'secret-file-owner',
          'Secret-file thuộc owner khác tiến trình Agent (và không phải root). Vault vẫn LOCKED.',
        );
      }
      const mode = info.mode & 0o777;
      const inAllowedDir = isInAllowedDir(
        resolved,
        await allowedSecretDirs(env),
      );
      if ((mode & 0o022) !== 0 || (!inAllowedDir && (mode & 0o044) !== 0)) {
        throw new VaultError(
          'secret-file-permissions',
          'Quyền secret-file quá rộng (yêu cầu 0600 ngoài vùng secret Docker/systemd). Vault vẫn LOCKED.',
        );
      }
    }
    const buffer = Buffer.alloc(MAX_SECRET_FILE_BYTES + 1);
    let offset = 0;
    try {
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
    } catch {
      buffer.fill(0);
      throw new VaultError(
        'secret-file-unreadable',
        'Không đọc được secret-file. Vault vẫn LOCKED; không tự sinh khóa thay thế.',
      );
    }
    if (offset > MAX_SECRET_FILE_BYTES) {
      buffer.fill(0);
      throw new VaultError(
        'secret-file-invalid',
        'Secret-file quá lớn cho một khóa 256-bit. Vault vẫn LOCKED.',
      );
    }
    try {
      return parseSecretFileBytes(buffer.subarray(0, offset));
    } finally {
      buffer.fill(0);
    }
  } finally {
    await handle.close().catch(() => undefined);
  }
}
