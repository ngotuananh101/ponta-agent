/**
 * Cấu hình nhà cung cấp model cho Agent.
 *
 * Kiến trúc giữ hai khả năng ngang nhau về mặt cấu hình:
 * - `custom-gateway`: gateway riêng tương thích Anthropic Messages API.
 * - `anthropic-direct`: gọi thẳng Anthropic bằng API key của chủ bản cài.
 *
 * PA-005 chỉ kiểm thử thực tế `custom-gateway`. Kiểm thử
 * `anthropic-direct` là DEFERRED, không phải điều kiện PASS của PA-005,
 * và không bao giờ là đường fallback tự động khi gateway lỗi/thiếu cấu hình.
 */
export type ProviderKind = 'custom-gateway' | 'anthropic-direct';

export type Credential =
  { kind: 'auth-token'; value: string } | { kind: 'api-key'; value: string };

export interface ProviderConfig {
  kind: ProviderKind;
  /** Chỉ có với custom-gateway. Không chứa `/v1` ở cuối. */
  baseUrl?: string;
  credential: Credential;
  model: string;
  /** Model phụ cho tác vụ nền của Claude Code; mặc định dùng `model`. */
  smallModel?: string;
}

/** Tên biến môi trường của harness PA-005 (đặt trong `.env.local` ở gốc repo). */
export const PA005_ENV = {
  baseUrl: 'PONTA_PA005_GATEWAY_BASE_URL',
  authToken: 'PONTA_PA005_GATEWAY_AUTH_TOKEN',
  apiKey: 'PONTA_PA005_GATEWAY_API_KEY',
  model: 'PONTA_PA005_GATEWAY_MODEL',
  smallModel: 'PONTA_PA005_GATEWAY_SMALL_MODEL',
} as const;

export interface EnvStatusEntry {
  name: string;
  state: 'set' | 'empty';
}

/** Chỉ báo set/empty, không bao giờ in giá trị. */
export function pa005EnvStatus(
  env: Record<string, string | undefined>,
): EnvStatusEntry[] {
  return Object.values(PA005_ENV).map((name) => ({
    name,
    state: env[name]?.trim() ? 'set' : 'empty',
  }));
}

export type ParseResult =
  { ok: true; config: ProviderConfig } | { ok: false; problems: string[] };

function isLoopback(hostname: string): boolean {
  return (
    hostname === 'localhost' ||
    hostname === '127.0.0.1' ||
    hostname === '::1' ||
    hostname.endsWith('.localhost')
  );
}

export function validateBaseUrl(raw: string): string | undefined {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    return `${PA005_ENV.baseUrl} không phải URL hợp lệ`;
  }
  if (
    url.protocol !== 'https:' &&
    !(url.protocol === 'http:' && isLoopback(url.hostname))
  ) {
    return `${PA005_ENV.baseUrl} phải dùng https (http chỉ cho localhost)`;
  }
  if (url.username || url.password) {
    return `${PA005_ENV.baseUrl} không được chứa thông tin đăng nhập trong URL`;
  }
  if (url.search || url.hash) {
    return `${PA005_ENV.baseUrl} không được chứa query/fragment`;
  }
  const path = url.pathname.replace(/\/+$/, '');
  if (path === '/v1' || path.endsWith('/v1')) {
    return `${PA005_ENV.baseUrl} không được kết thúc bằng /v1 (Claude Code tự thêm /v1/messages)`;
  }
  return undefined;
}

export function normalizeBaseUrl(raw: string): string {
  const url = new URL(raw);
  url.pathname = url.pathname.replace(/\/+$/, '');
  return url.toString().replace(/\/$/, '');
}

/**
 * Đọc cấu hình Custom Gateway cho PA-005 từ biến `PONTA_PA005_*`.
 *
 * Cố ý bỏ qua mọi biến `ANTHROPIC_*`/`CLAUDE_CODE_OAUTH_TOKEN` có sẵn trong
 * môi trường: thiếu cấu hình gateway thì BLOCKED, không tự chuyển sang
 * Anthropic trực tiếp hay phiên đăng nhập Claude Code của máy.
 */
export function parsePa005GatewayConfig(
  env: Record<string, string | undefined>,
): ParseResult {
  const problems: string[] = [];
  const baseUrl = env[PA005_ENV.baseUrl]?.trim();
  const authToken = env[PA005_ENV.authToken]?.trim();
  const apiKey = env[PA005_ENV.apiKey]?.trim();
  const model = env[PA005_ENV.model]?.trim();
  const smallModel = env[PA005_ENV.smallModel]?.trim();

  if (!baseUrl) {
    problems.push(`Thiếu ${PA005_ENV.baseUrl}`);
  } else {
    const problem = validateBaseUrl(baseUrl);
    if (problem) problems.push(problem);
  }
  if (authToken && apiKey) {
    problems.push(
      `Chỉ đặt một trong hai biến ${PA005_ENV.authToken} (Bearer) hoặc ${PA005_ENV.apiKey} (x-api-key), không đặt cả hai`,
    );
  } else if (!authToken && !apiKey) {
    problems.push(
      `Thiếu credential gateway: đặt ${PA005_ENV.authToken} hoặc ${PA005_ENV.apiKey}`,
    );
  }
  if (!model) {
    problems.push(`Thiếu ${PA005_ENV.model}`);
  } else if (/\s/.test(model)) {
    problems.push(`${PA005_ENV.model} không được chứa khoảng trắng`);
  }
  if (smallModel && /\s/.test(smallModel)) {
    problems.push(`${PA005_ENV.smallModel} không được chứa khoảng trắng`);
  }
  if (problems.length > 0 || !baseUrl || !model || (!authToken && !apiKey)) {
    return { ok: false, problems };
  }
  return {
    ok: true,
    config: {
      kind: 'custom-gateway',
      baseUrl: normalizeBaseUrl(baseUrl),
      credential: authToken
        ? { kind: 'auth-token', value: authToken }
        : { kind: 'api-key', value: apiKey as string },
      model,
      ...(smallModel ? { smallModel } : {}),
    },
  };
}

/**
 * Biến môi trường kế thừa phải loại bỏ trước khi spawn Claude Code, để
 * credential/đích của phiên khác không lọt sang gateway và không tạo
 * fallback ngầm sang Anthropic/Bedrock/Vertex/Foundry.
 */
const STRIPPED_ENV = [
  'ANTHROPIC_API_KEY',
  'ANTHROPIC_AUTH_TOKEN',
  'ANTHROPIC_BASE_URL',
  'ANTHROPIC_MODEL',
  'ANTHROPIC_DEFAULT_HAIKU_MODEL',
  'ANTHROPIC_DEFAULT_SONNET_MODEL',
  'ANTHROPIC_DEFAULT_OPUS_MODEL',
  'ANTHROPIC_CUSTOM_HEADERS',
  'CLAUDE_CODE_OAUTH_TOKEN',
  'CLAUDE_CODE_SUBAGENT_MODEL',
  'CLAUDE_CODE_USE_BEDROCK',
  'CLAUDE_CODE_USE_VERTEX',
  'CLAUDE_CODE_USE_FOUNDRY',
  'ANTHROPIC_FOUNDRY_API_KEY',
  'ANTHROPIC_FOUNDRY_BASE_URL',
  'ANTHROPIC_FOUNDRY_RESOURCE',
  ...Object.values(PA005_ENV),
] as const;

/**
 * Dựng `options.env` cho Claude Agent SDK từ cấu hình nhà cung cấp đã chọn.
 * TypeScript SDK thay toàn bộ môi trường của tiến trình con khi đặt `env`,
 * nên phải trải `baseEnv` trước rồi mới ghi đè các biến của nhà cung cấp.
 *
 * Với `anthropic-direct` (DEFERRED ở PA-005) không đặt `ANTHROPIC_BASE_URL`;
 * hàm này chỉ chứng minh kiến trúc giữ được khả năng đó, harness PA-005
 * không gọi đường này.
 */
export function buildProviderEnv(
  config: ProviderConfig,
  baseEnv: Record<string, string | undefined>,
): Record<string, string | undefined> {
  const env: Record<string, string | undefined> = { ...baseEnv };
  for (const name of STRIPPED_ENV) delete env[name];

  if (config.kind === 'custom-gateway') {
    if (!config.baseUrl) {
      throw new Error('custom-gateway thiếu baseUrl');
    }
    env.ANTHROPIC_BASE_URL = config.baseUrl;
  }
  if (config.credential.kind === 'auth-token') {
    env.ANTHROPIC_AUTH_TOKEN = config.credential.value;
  } else {
    env.ANTHROPIC_API_KEY = config.credential.value;
  }
  const small = config.smallModel ?? config.model;
  env.ANTHROPIC_MODEL = config.model;
  // Ghim mọi model mặc định về model của gateway để Claude Code không gọi
  // tên model mà gateway không phục vụ cho tác vụ nền/subagent.
  env.ANTHROPIC_DEFAULT_HAIKU_MODEL = small;
  env.ANTHROPIC_DEFAULT_SONNET_MODEL = config.model;
  env.ANTHROPIC_DEFAULT_OPUS_MODEL = config.model;
  env.CLAUDE_CODE_SUBAGENT_MODEL = small;
  env.CLAUDE_AGENT_SDK_CLIENT_APP = 'ponta-agent-pa005/0.0.0';
  env.CLAUDE_CODE_MAX_RETRIES = '2';
  env.API_TIMEOUT_MS = '120000';
  // Không gửi telemetry/báo lỗi ra ngoài trong lúc kiểm thử gateway riêng.
  env.CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC = '1';
  env.DISABLE_TELEMETRY = '1';
  env.DISABLE_ERROR_REPORTING = '1';
  return env;
}
