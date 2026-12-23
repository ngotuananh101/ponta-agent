/**
 * Harness kiểm thử thực tế PA-005 qua Custom Gateway.
 *
 * - Chỉ đọc cấu hình `PONTA_PA005_GATEWAY_*` từ biến môi trường tiến trình
 *   hoặc `.env.local` ở gốc repo (không commit, đã có trong .gitignore).
 * - Thiếu cấu hình: in trạng thái set/empty, kết luận BLOCKED, mã thoát 2,
 *   không gọi mạng và không fallback sang Anthropic trực tiếp.
 * - Có cấu hình: chạy năm ca tự tạo bằng Claude Agent SDK qua gateway,
 *   lưu fixture đã lọc vào `fixtures/pa-005/`, mã thoát 0 khi cả năm đạt,
 *   1 khi có ca không đạt.
 * - `--check-config`: chỉ kiểm tra cấu hình, không gọi gateway.
 *
 * Không in giá trị credential/base URL ra log hay fixture.
 */
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  evaluateCase,
  PA005_CASES,
  type Pa005Case,
  type RunSummary,
  TOOL_INPUT_FILENAME,
  TOOL_INPUT_MARKER,
} from './cases.js';
import {
  buildProviderEnv,
  type ProviderConfig,
  pa005EnvStatus,
  parsePa005GatewayConfig,
} from './gateway.js';
import { redactString, sanitizeValue } from './sanitize.js';

const packageDir = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const repoRoot = resolve(packageDir, '..', '..');
const fixtureDir = join(packageDir, 'fixtures', 'pa-005');
const CASE_TIMEOUT_MS = 180_000;

function parseDotEnv(text: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const line of text.split(/\r?\n/)) {
    const match = line.match(
      /^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$/,
    );
    if (!match) continue;
    let value = match[2].trim();
    if (
      (value.startsWith('"') && value.endsWith('"')) ||
      (value.startsWith("'") && value.endsWith("'"))
    ) {
      value = value.slice(1, -1);
    }
    out[match[1]] = value;
  }
  return out;
}

async function loadEnv(): Promise<{
  env: Record<string, string | undefined>;
  source: string;
}> {
  const envFile =
    process.env.PONTA_PA005_ENV_FILE ?? join(repoRoot, '.env.local');
  let fileEnv: Record<string, string> = {};
  let source = 'biến môi trường tiến trình';
  try {
    fileEnv = parseDotEnv(await readFile(envFile, 'utf8'));
    source = `.env.local ở gốc repo + biến môi trường tiến trình (tiến trình thắng)`;
  } catch {
    // Không có .env.local là trạng thái BLOCKED bình thường, xử lý ở dưới.
  }
  return { env: { ...fileEnv, ...process.env }, source };
}

function asRecord(value: unknown): Record<string, unknown> {
  return value && typeof value === 'object'
    ? (value as Record<string, unknown>)
    : {};
}

function summarize(messages: unknown[], thrownError?: string): RunSummary {
  const summary: RunSummary = {
    resultText: '',
    assistantText: '',
    stopReasons: [],
    toolUses: [],
    toolResults: [],
    ...(thrownError ? { thrownError } : {}),
  };
  for (const raw of messages) {
    const msg = asRecord(raw);
    if (msg.type === 'result') {
      summary.resultSubtype = String(msg.subtype ?? '');
      summary.resultIsError = msg.is_error === true;
      if (typeof msg.result === 'string') summary.resultText = msg.result;
      if (typeof msg.stop_reason === 'string') {
        summary.stopReasons.push(msg.stop_reason);
      }
    }
    if (
      msg.type === 'system' &&
      String(msg.subtype ?? '').includes('refusal')
    ) {
      summary.stopReasons.push('refusal');
    }
    const inner = asRecord(msg.message);
    if (typeof inner.stop_reason === 'string') {
      summary.stopReasons.push(inner.stop_reason);
    }
    const content = Array.isArray(inner.content) ? inner.content : [];
    for (const rawBlock of content) {
      const block = asRecord(rawBlock);
      if (block.type === 'text' && typeof block.text === 'string') {
        summary.assistantText += block.text;
      }
      if (block.type === 'tool_use' && typeof block.name === 'string') {
        summary.toolUses.push({ name: block.name });
      }
      if (block.type === 'tool_result') {
        summary.toolResults.push({ isError: block.is_error === true });
      }
    }
  }
  return summary;
}

async function sdkVersion(): Promise<string> {
  try {
    const pkg = JSON.parse(
      await readFile(
        join(
          packageDir,
          'node_modules',
          '@anthropic-ai',
          'claude-agent-sdk',
          'package.json',
        ),
        'utf8',
      ),
    ) as { version?: string };
    return pkg.version ?? 'unknown';
  } catch {
    return 'unknown';
  }
}

async function runCase(
  testCase: Pa005Case,
  config: ProviderConfig,
  cwd: string,
): Promise<boolean> {
  const effective: ProviderConfig = testCase.useInvalidModel
    ? {
        ...config,
        model: `${config.model}__ponta_pa005_invalid__`,
        smallModel: `${config.model}__ponta_pa005_invalid__`,
      }
    : config;
  const secrets = [config.credential.value, config.baseUrl ?? ''];
  const paths = [repoRoot, cwd, packageDir];
  const messages: unknown[] = [];
  const stderrChunks: string[] = [];
  let thrownError: string | undefined;
  const started = Date.now();
  const abort = new AbortController();
  const timer = setTimeout(() => abort.abort(), CASE_TIMEOUT_MS);
  try {
    // Import động: đường BLOCKED không nạp SDK, không spawn tiến trình nào.
    const { query } = await import('@anthropic-ai/claude-agent-sdk');
    const stream = query({
      prompt: testCase.prompt,
      options: {
        model: effective.model,
        cwd,
        tools: testCase.tools,
        allowedTools: testCase.allowedTools,
        permissionMode: 'dontAsk',
        maxTurns: testCase.maxTurns,
        settingSources: [],
        strictMcpConfig: true,
        persistSession: false,
        abortController: abort,
        env: buildProviderEnv(effective, process.env),
        stderr: (data: string) => stderrChunks.push(data),
      },
    });
    for await (const message of stream) {
      messages.push(message);
    }
  } catch (error) {
    thrownError = redactString(
      error instanceof Error ? error.message : String(error),
      { secrets, paths },
    );
  } finally {
    clearTimeout(timer);
  }
  const summary = summarize(messages, thrownError);
  const evaluation = evaluateCase(testCase.id, summary);
  const fixture = sanitizeValue(
    {
      case: testCase.id,
      title: testCase.title,
      recordedAt: new Date().toISOString(),
      provider: 'custom-gateway',
      gatewayBaseUrl: '[redacted]',
      model: effective.model,
      sdk: `@anthropic-ai/claude-agent-sdk@${await sdkVersion()}`,
      prompt: testCase.prompt,
      durationMs: Date.now() - started,
      evaluation,
      summary: {
        resultSubtype: summary.resultSubtype ?? null,
        resultIsError: summary.resultIsError ?? null,
        stopReasons: summary.stopReasons,
        toolUses: summary.toolUses,
        toolResults: summary.toolResults,
        thrownError: summary.thrownError ?? null,
      },
      messages,
      stderr: stderrChunks.join('').slice(0, 4000),
    },
    { secrets, paths },
  );
  await mkdir(fixtureDir, { recursive: true });
  await writeFile(
    join(fixtureDir, `${testCase.id}.json`),
    `${JSON.stringify(fixture, null, 2)}\n`,
    'utf8',
  );
  console.log(
    `${evaluation.passed ? 'PASS' : 'FAIL'} ${testCase.id} (${Date.now() - started}ms)`,
  );
  for (const c of evaluation.checks) {
    console.log(`  ${c.passed ? '✓' : '✗'} ${c.name}: ${c.detail}`);
  }
  return evaluation.passed;
}

async function main(): Promise<number> {
  const { env, source } = await loadEnv();
  console.log(`PA-005 Custom Gateway harness · nguồn cấu hình: ${source}`);
  for (const entry of pa005EnvStatus(env)) {
    console.log(`  ${entry.name}: ${entry.state}`);
  }
  const parsed = parsePa005GatewayConfig(env);
  if (!parsed.ok) {
    console.log('BLOCKED: chưa đủ cấu hình Custom Gateway.');
    for (const problem of parsed.problems) console.log(`  - ${problem}`);
    console.log(
      'Điền các biến trên vào .env.local ở gốc repo (xem .env.example) rồi chạy lại. Không fallback sang Anthropic trực tiếp.',
    );
    return 2;
  }
  if (process.argv.includes('--check-config')) {
    console.log(
      'Cấu hình Custom Gateway hợp lệ về hình thức. Chưa gọi gateway.',
    );
    return 0;
  }
  const cwd = await mkdtemp(join(tmpdir(), 'ponta-pa005-'));
  try {
    await writeFile(
      join(cwd, TOOL_INPUT_FILENAME),
      `${TOOL_INPUT_MARKER}\n`,
      'utf8',
    );
    const results: Record<string, boolean> = {};
    for (const testCase of PA005_CASES) {
      results[testCase.id] = await runCase(testCase, parsed.config, cwd);
    }
    const allPassed = Object.values(results).every(Boolean);
    await writeFile(
      join(fixtureDir, 'summary.json'),
      `${JSON.stringify(
        {
          recordedAt: new Date().toISOString(),
          provider: 'custom-gateway',
          model: parsed.config.model,
          anthropicDirect: 'DEFERRED',
          results,
          allPassed,
        },
        null,
        2,
      )}\n`,
      'utf8',
    );
    console.log(
      allPassed
        ? 'PA-005: cả năm ca đạt qua Custom Gateway. Fixture đã lọc ở fixtures/pa-005/.'
        : 'PA-005: còn ca chưa đạt, xem fixture đã lọc ở fixtures/pa-005/.',
    );
    return allPassed ? 0 : 1;
  } finally {
    await rm(cwd, { recursive: true, force: true });
  }
}

main()
  .then((code) => {
    process.exitCode = code;
  })
  .catch((error: unknown) => {
    console.error(
      `PA-005 harness lỗi: ${redactString(error instanceof Error ? error.message : String(error))}`,
    );
    process.exitCode = 1;
  });
