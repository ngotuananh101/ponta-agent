/**
 * Cấu hình realtime một giao thức Pusher cho toàn bản cài (D07, PA-007, D16).
 *
 * PA-007 chỉ kiểm chứng Pusher Cloud thật bằng 4 biến môi trường chuẩn
 * (`PUSHER_APP_ID`, `PUSHER_KEY`, `PUSHER_SECRET`, `PUSHER_CLUSTER`); đủ
 * Cloud PASS là đủ tick, server tự host không bắt buộc ở mốc này.
 *
 * Kiến trúc vẫn giữ hai dạng cấu hình dùng chung một client pusher-js và
 * cùng quy trình ký kênh:
 * - `cloud`: Pusher Cloud, xác định bằng cluster.
 * - `custom`: server tự host tương thích Pusher (ví dụ Reverb, Soketi,
 *   ponta-socket), xác định bằng host/port/TLS/path. Không có adapter,
 *   preset hay nhánh riêng theo thương hiệu server. Dạng này được kiểm tra
 *   ở mức cấu hình/options (PA-016, PA-033), chưa phải bằng chứng một
 *   server tự host thật đã tương thích.
 *
 * `appSecret` và `appId` chỉ ở backend (Next.js ký kênh, harness PA-007).
 * Client Web/Node chỉ nhận `PublicRealtimeConfig` qua `toPublicConfig`.
 */

export type RealtimeTargetKind = 'cloud' | 'custom';

export interface CloudRealtimeConfig {
  kind: 'cloud';
  appId: string;
  appKey: string;
  appSecret: string;
  cluster: string;
}

export interface CustomRealtimeConfig {
  kind: 'custom';
  appId: string;
  appKey: string;
  appSecret: string;
  host: string;
  port: number;
  useTls: boolean;
  /** Tiền tố đường dẫn WebSocket tùy chọn, ví dụ `/pusher`. */
  path?: string;
}

export type RealtimeConfig = CloudRealtimeConfig | CustomRealtimeConfig;

/** Phần cấu hình được phép đưa xuống client: không appId, không secret. */
export type PublicRealtimeConfig =
  | { kind: 'cloud'; appKey: string; cluster: string }
  | {
      kind: 'custom';
      appKey: string;
      host: string;
      port: number;
      useTls: boolean;
      path?: string;
    };

/**
 * Bốn biến môi trường chuẩn của Pusher Cloud (đặt trong `.env.local` ở gốc
 * repo). `NEXT_PUBLIC_PUSHER_KEY`/`NEXT_PUBLIC_PUSHER_CLUSTER` được chấp
 * nhận thay cho `PUSHER_KEY`/`PUSHER_CLUSTER` nếu chủ bản cài đã dùng tên
 * đó cho phía trình duyệt; không cần điền cả hai tên.
 */
export const PUSHER_ENV = {
  appId: 'PUSHER_APP_ID',
  key: 'PUSHER_KEY',
  secret: 'PUSHER_SECRET',
  cluster: 'PUSHER_CLUSTER',
} as const;

const PUSHER_ENV_ALIASES: Partial<Record<keyof typeof PUSHER_ENV, string>> = {
  key: 'NEXT_PUBLIC_PUSHER_KEY',
  cluster: 'NEXT_PUBLIC_PUSHER_CLUSTER',
};

/** Bốn biến bắt buộc cho PA-007; chỉ Pusher Cloud, không đích tự host. */
export const PUSHER_REQUIRED_ENV: string[] = Object.values(PUSHER_ENV);

/**
 * Cổng spike của Route Handler ký kênh. Harness tự bật cho tiến trình
 * Next.js cục bộ của nó; chủ bản cài không cần điền và không được bật trên
 * bản đã triển khai. Phân quyền thật thuộc PA-030.
 */
export const REALTIME_SPIKE_ENV = 'REALTIME_SPIKE_ENABLED';

export interface EnvStatusEntry {
  name: string;
  state: 'set' | 'empty';
}

function envValue(
  env: Record<string, string | undefined>,
  field: keyof typeof PUSHER_ENV,
): string | undefined {
  const alias = PUSHER_ENV_ALIASES[field];
  return (
    env[PUSHER_ENV[field]]?.trim() || (alias ? env[alias]?.trim() : undefined)
  );
}

/** Chỉ báo set/empty của 4 biến chuẩn, không bao giờ in giá trị. */
export function pusherEnvStatus(
  env: Record<string, string | undefined>,
): EnvStatusEntry[] {
  return (Object.keys(PUSHER_ENV) as (keyof typeof PUSHER_ENV)[]).map(
    (field) => ({
      name: PUSHER_ENV[field],
      state: envValue(env, field) ? 'set' : 'empty',
    }),
  );
}

export type ParseConfigResult =
  { ok: true; config: RealtimeConfig } | { ok: false; problems: string[] };

function requiredValue(
  value: string | undefined,
  name: string,
  problems: string[],
): string | undefined {
  if (!value) {
    problems.push(`Thiếu ${name}`);
    return undefined;
  }
  if (/\s/.test(value)) {
    problems.push(`${name} không được chứa khoảng trắng`);
    return undefined;
  }
  return value;
}

/**
 * Đọc cấu hình Pusher Cloud từ 4 biến chuẩn. Đây là đích duy nhất PA-007
 * kiểm chứng thật; thiếu biến là BLOCKED, không tự chuyển sang đích khác.
 */
export function parsePusherConfig(
  env: Record<string, string | undefined>,
): ParseConfigResult {
  const problems: string[] = [];
  const appId = requiredValue(
    envValue(env, 'appId'),
    PUSHER_ENV.appId,
    problems,
  );
  const appKey = requiredValue(envValue(env, 'key'), PUSHER_ENV.key, problems);
  const appSecret = requiredValue(
    envValue(env, 'secret'),
    PUSHER_ENV.secret,
    problems,
  );
  const cluster = requiredValue(
    envValue(env, 'cluster'),
    PUSHER_ENV.cluster,
    problems,
  );
  if (cluster && !/^[a-z0-9-]+$/i.test(cluster)) {
    problems.push(`${PUSHER_ENV.cluster} chỉ gồm chữ, số và dấu gạch ngang`);
  }
  if (problems.length > 0 || !appId || !appKey || !appSecret || !cluster) {
    return { ok: false, problems };
  }
  return {
    ok: true,
    config: { kind: 'cloud', appId, appKey, appSecret, cluster },
  };
}

/** Đầu vào cấu hình tự host, ví dụ từ Settings của bản cài (PA-033). */
export interface CustomConfigInput {
  appId?: string;
  appKey?: string;
  appSecret?: string;
  host?: string;
  port?: string | number;
  useTls?: string | boolean;
  path?: string;
}

function validateHost(host: string): string | undefined {
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(host)) {
    return 'host chỉ là hostname/IP, không kèm scheme (TLS khai riêng ở useTls)';
  }
  if (/[/:?#@\s]/.test(host)) {
    return 'host không được chứa port, đường dẫn hay thông tin đăng nhập';
  }
  if (
    !/^[a-z0-9.-]+$/i.test(host) ||
    host.startsWith('.') ||
    host.endsWith('.')
  ) {
    return 'host không phải hostname/IP hợp lệ';
  }
  return undefined;
}

/**
 * Kiểm tra hình thức cấu hình server tự host tương thích Pusher. Giữ khả
 * năng kiến trúc cho PA-016/PA-033; PA-007 không bắt buộc chạy đích này và
 * kết quả kiểm tra hình thức không phải bằng chứng tương thích thật.
 */
export function validateCustomConfig(
  input: CustomConfigInput,
): ParseConfigResult {
  const problems: string[] = [];
  const appId = requiredValue(input.appId?.trim(), 'appId', problems);
  const appKey = requiredValue(input.appKey?.trim(), 'appKey', problems);
  const appSecret = requiredValue(
    input.appSecret?.trim(),
    'appSecret',
    problems,
  );
  const host = requiredValue(input.host?.trim(), 'host', problems);
  const portRaw =
    input.port === undefined ? undefined : String(input.port).trim();
  const useTlsRaw =
    input.useTls === undefined ? undefined : String(input.useTls).trim();
  const pathRaw = input.path?.trim();
  if (!portRaw) problems.push('Thiếu port');
  if (!useTlsRaw) problems.push('Thiếu useTls');

  if (host) {
    const problem = validateHost(host);
    if (problem) problems.push(problem);
  }
  let port: number | undefined;
  if (portRaw) {
    port = Number(portRaw);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      problems.push('port phải là số nguyên 1-65535');
      port = undefined;
    }
  }
  let useTls: boolean | undefined;
  if (useTlsRaw) {
    const normalized = useTlsRaw.toLowerCase();
    if (['true', '1', 'yes'].includes(normalized)) useTls = true;
    else if (['false', '0', 'no'].includes(normalized)) useTls = false;
    else problems.push('useTls phải là true hoặc false');
  }
  let path: string | undefined;
  if (pathRaw) {
    if (!pathRaw.startsWith('/') || /[?#\s]/.test(pathRaw)) {
      problems.push(
        'path phải bắt đầu bằng / và không chứa query/fragment/khoảng trắng',
      );
    } else {
      path = pathRaw.replace(/\/+$/, '') || undefined;
    }
  }
  if (
    problems.length > 0 ||
    !appId ||
    !appKey ||
    !appSecret ||
    !host ||
    port === undefined ||
    useTls === undefined
  ) {
    return { ok: false, problems };
  }
  return {
    ok: true,
    config: {
      kind: 'custom',
      appId,
      appKey,
      appSecret,
      host,
      port,
      useTls,
      ...(path ? { path } : {}),
    },
  };
}

/** Bỏ appId/secret trước khi đưa cấu hình xuống Web/Node client. */
export function toPublicConfig(config: RealtimeConfig): PublicRealtimeConfig {
  if (config.kind === 'cloud') {
    return { kind: 'cloud', appKey: config.appKey, cluster: config.cluster };
  }
  return {
    kind: 'custom',
    appKey: config.appKey,
    host: config.host,
    port: config.port,
    useTls: config.useTls,
    ...(config.path ? { path: config.path } : {}),
  };
}

/** Giá trị phải xóa khỏi mọi log/bằng chứng của đích này. */
export function configSecrets(config: RealtimeConfig): string[] {
  const values = [config.appSecret, config.appId, config.appKey];
  if (config.kind === 'cloud') values.push(config.cluster);
  else {
    values.push(config.host);
    if (config.path) values.push(config.path);
  }
  return values.filter(Boolean);
}
