/**
 * Harness kiểm thử thực tế PA-007: endpoint Pusher Cloud của chủ bản cài.
 *
 * Phạm vi đã chốt (D16): chỉ Pusher Cloud thật, cấu hình bằng 4 biến chuẩn
 * `PUSHER_APP_ID`, `PUSHER_KEY`, `PUSHER_SECRET`, `PUSHER_CLUSTER` trong
 * `.env.local` ở gốc repo (bật Client Events cho app). Cloud PASS là đủ
 * tick PA-007; server tự host tương thích Pusher không bắt buộc ở mốc này
 * và không được suy ra là đã tương thích khi chưa chạy thật.
 * Kiểm tra:
 * - Web và Node dùng cùng cấu hình công khai của chủ bản cài (pusher-js).
 * - Ký kênh private: vai Web xin chữ ký qua Route Handler Next.js
 *   (`/api/realtime/auth`, thư viện `pusher` phía server), vai Node ký
 *   trong tiến trình bằng cùng mã server; chữ ký sai bị từ chối.
 * - Sự kiện client hai chiều Web <-> Node và sự kiện server, kèm metadata
 *   (probeId, seq, from/to, kind, sentAt, nonce) đối chiếu ở đầu nhận.
 * - Ngắt/kết nối lại phía Node: ký kênh lại và trao đổi tiếp được.
 *
 * Thiếu biến nào thì BLOCKED (chỉ in set/empty, không gọi mạng, không tự
 * chuyển đích). Mã thoát: 0 PASS, 1 FAIL, 2 BLOCKED vì thiếu cấu hình.
 * `--check-config` chỉ kiểm tra hình thức; `--no-next` bỏ qua Next.js và
 * ký trong tiến trình (kết quả không PASS); `--timeout-ms=<ms>` đổi thời
 * gian chờ mỗi bước (mặc định 15000).
 *
 * Không in secret/appId/appKey/cluster/socket id/chữ ký kênh; bằng chứng
 * đã lọc lưu ở `fixtures/pa-007/summary.json`.
 */
import { type ChildProcess, spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { access, mkdir, readFile, writeFile } from 'node:fs/promises';
import { createServer } from 'node:net';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRealtimeClient, type RealtimeClient } from './client.js';
import {
  configSecrets,
  PUSHER_REQUIRED_ENV,
  parsePusherConfig,
  pusherEnvStatus,
  REALTIME_SPIKE_ENV,
  type RealtimeConfig,
  type RealtimeTargetKind,
  toPublicConfig,
} from './config.js';
import {
  buildProbePayload,
  CLIENT_PROBE_EVENT,
  type ProbeCheck,
  type ProbePayload,
  probeLatencyMs,
  SERVER_PROBE_EVENT,
  summarizeChecks,
  validateProbePayload,
} from './probe.js';
import { redactString, sanitizeValue } from './sanitize.js';
import { signChannel, triggerServerEvent } from './server.js';

const packageDir = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const repoRoot = resolve(packageDir, '..', '..');
const fixtureDir = join(packageDir, 'fixtures', 'pa-007');

type Env = Record<string, string | undefined>;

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

async function loadEnv(): Promise<{ env: Env; source: string }> {
  const envFile = join(repoRoot, '.env.local');
  let fileEnv: Record<string, string> = {};
  let source = 'biến môi trường tiến trình';
  try {
    fileEnv = parseDotEnv(await readFile(envFile, 'utf8'));
    source =
      '.env.local ở gốc repo + biến môi trường tiến trình (tiến trình thắng)';
  } catch {
    // Không có .env.local là trạng thái BLOCKED bình thường.
  }
  return { env: { ...fileEnv, ...process.env }, source };
}

function timeoutMs(): number {
  const arg = process.argv
    .find((value) => value.startsWith('--timeout-ms='))
    ?.split('=')[1];
  const raw = Number(arg);
  if (!Number.isFinite(raw) || raw <= 0) return 15_000;
  return Math.min(120_000, Math.max(1_000, raw));
}

function delay(ms: number): Promise<void> {
  return new Promise((resolveDelay) => setTimeout(resolveDelay, ms));
}

async function waitUntil(
  predicate: () => boolean,
  timeout: number,
  label: string,
): Promise<void> {
  const started = Date.now();
  while (!predicate()) {
    if (Date.now() - started > timeout) {
      throw new Error(`hết thời gian chờ ${label}`);
    }
    await delay(100);
  }
}

interface Bindable {
  bind(event: string, handler: (data: unknown) => void): void;
  unbind(event: string, handler: (data: unknown) => void): void;
}

function waitForEvent(
  target: Bindable,
  event: string,
  timeout: number,
  label: string,
): Promise<unknown> {
  return new Promise((resolveEvent, reject) => {
    const timer = setTimeout(() => {
      target.unbind(event, handler);
      reject(new Error(`hết thời gian chờ ${label}`));
    }, timeout);
    const handler = (data: unknown) => {
      clearTimeout(timer);
      target.unbind(event, handler);
      resolveEvent(data);
    };
    target.bind(event, handler);
  });
}

async function freePort(): Promise<number> {
  return new Promise((resolvePort, reject) => {
    const server = createServer();
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const address = server.address();
      const port = typeof address === 'object' && address ? address.port : 0;
      server.close(() => resolvePort(port));
    });
  });
}

interface NextServer {
  baseUrl: string;
  stop: () => void;
}

/**
 * Khởi động Next.js cục bộ để vai Web xin chữ ký qua Route Handler thật.
 * Chỉ truyền 4 biến Pusher chuẩn (kèm alias NEXT_PUBLIC_*) và bật cổng
 * spike; route tự tắt khi thiếu `REALTIME_SPIKE_ENABLED=1`.
 */
async function startNextServer(env: Env, timeout: number): Promise<NextServer> {
  const port = await freePort();
  const webDir = join(repoRoot, 'apps', 'web');
  let mode = 'dev';
  try {
    await access(join(webDir, '.next', 'BUILD_ID'));
    mode = 'start';
  } catch {
    mode = 'dev';
  }
  const childEnv: Record<string, string> = {};
  for (const name of ['PATH', 'HOME', 'TMPDIR', 'LANG']) {
    if (process.env[name]) childEnv[name] = process.env[name] as string;
  }
  for (const name of [
    ...PUSHER_REQUIRED_ENV,
    'NEXT_PUBLIC_PUSHER_KEY',
    'NEXT_PUBLIC_PUSHER_CLUSTER',
  ]) {
    if (env[name]) childEnv[name] = env[name] as string;
  }
  childEnv[REALTIME_SPIKE_ENV] = '1';
  if (env.DATABASE_URL) childEnv.DATABASE_URL = env.DATABASE_URL;

  const child: ChildProcess = spawn(
    'pnpm',
    [
      '--filter',
      '@ponta/web',
      'exec',
      'next',
      mode,
      '-p',
      String(port),
      '-H',
      '127.0.0.1',
    ],
    {
      cwd: repoRoot,
      env: childEnv,
      detached: true,
      stdio: ['ignore', 'pipe', 'pipe'],
    },
  );
  let output = '';
  child.stdout?.on('data', (chunk: Buffer) => {
    output = (output + chunk.toString()).slice(-4000);
  });
  child.stderr?.on('data', (chunk: Buffer) => {
    output = (output + chunk.toString()).slice(-4000);
  });
  let exited = false;
  child.once('exit', () => {
    exited = true;
  });

  const baseUrl = `http://127.0.0.1:${port}`;
  const started = Date.now();
  const deadline = Math.max(timeout, 60_000);
  for (;;) {
    if (exited) {
      throw new Error(
        `Next.js (${mode}) thoát sớm: ${redactString(output.slice(-500))}`,
      );
    }
    try {
      // Bất kỳ mã HTTP nào cũng chứng minh server đã lên (health có thể 503
      // khi chưa cấu hình DATABASE_URL, không liên quan PA-007).
      await fetch(`${baseUrl}/api/health`, {
        signal: AbortSignal.timeout(2_000),
      });
      break;
    } catch {
      if (Date.now() - started > deadline) {
        throw new Error(`Next.js (${mode}) không sẵn sàng sau ${deadline}ms`);
      }
      await delay(500);
    }
  }
  return {
    baseUrl,
    stop: () => {
      if (child.pid) {
        try {
          process.kill(-child.pid, 'SIGTERM');
        } catch {
          child.kill('SIGTERM');
        }
      }
    },
  };
}

interface TargetEvidence {
  target: RealtimeTargetKind;
  status: 'PASS' | 'FAIL' | 'BLOCKED';
  checks: ProbeCheck[];
  authCalls: { web: number; node: number; nextHttpStatuses: number[] };
  stateTransitions: { web: string[]; node: string[] };
  durationMs: number;
  problems?: string[];
}

async function runTarget(
  config: RealtimeConfig,
  options: { env: Env; timeout: number; nextBaseUrl?: string },
): Promise<TargetEvidence> {
  const started = Date.now();
  const secrets = configSecrets(config);
  const checks: ProbeCheck[] = [];
  const authCalls = { web: 0, node: 0, nextHttpStatuses: [] as number[] };
  const stateTransitions = { web: [] as string[], node: [] as string[] };
  const probeId = `pa007-${randomBytes(6).toString('hex')}`;
  const channelName = `private-pa007-${randomBytes(8).toString('hex')}`;
  const clients: RealtimeClient[] = [];

  const record = (name: string, passed: boolean, detail: string) => {
    const clean = redactString(detail, { secrets });
    checks.push({ name, passed, detail: clean });
    console.log(`  ${passed ? '✓' : '✗'} ${name}: ${clean}`);
  };
  const step = async <T>(
    name: string,
    fn: () => Promise<{ value: T; detail: string }>,
  ): Promise<T | undefined> => {
    try {
      const { value, detail } = await fn();
      record(name, true, detail);
      return value;
    } catch (error) {
      record(
        name,
        false,
        error instanceof Error ? error.message : String(error),
      );
      return undefined;
    }
  };

  const publicConfig = toPublicConfig(config);
  const webAuthorizer = async (params: {
    socketId: string;
    channelName: string;
  }) => {
    authCalls.web += 1;
    if (!options.nextBaseUrl) {
      return signChannel(config, params.socketId, params.channelName);
    }
    const body = new URLSearchParams({
      socket_id: params.socketId,
      channel_name: params.channelName,
    });
    const response = await fetch(`${options.nextBaseUrl}/api/realtime/auth`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body,
      signal: AbortSignal.timeout(options.timeout),
    });
    authCalls.nextHttpStatuses.push(response.status);
    if (!response.ok) {
      throw new Error(`Next.js ký kênh trả HTTP ${response.status}`);
    }
    return (await response.json()) as { auth: string };
  };
  const nodeAuthorizer = async (params: {
    socketId: string;
    channelName: string;
  }) => {
    authCalls.node += 1;
    return signChannel(config, params.socketId, params.channelName);
  };

  const web = createRealtimeClient(publicConfig, { authorizer: webAuthorizer });
  const node = createRealtimeClient(publicConfig, {
    authorizer: nodeAuthorizer,
  });
  clients.push(web, node);
  for (const [role, client] of [
    ['web', web],
    ['node', node],
  ] as const) {
    client.connection.bind('state_change', (states: { current: string }) => {
      stateTransitions[role].push(states.current);
    });
  }

  try {
    await step('kết nối Web và Node bằng cùng cấu hình công khai', async () => {
      await waitUntil(
        () =>
          web.connection.state === 'connected' &&
          node.connection.state === 'connected',
        options.timeout,
        'Web/Node connected',
      );
      if (!web.connection.socket_id || !node.connection.socket_id) {
        throw new Error('thiếu socket_id sau khi kết nối');
      }
      return {
        value: true,
        detail: `web=${web.connection.state}, node=${node.connection.state}, socket_id có mặt (đã ẩn)`,
      };
    });

    const webChannel = web.subscribe(channelName);
    const nodeChannel = node.subscribe(channelName);
    await step('ký kênh private và đăng ký kênh hai phía', async () => {
      await waitUntil(
        () => webChannel.subscribed && nodeChannel.subscribed,
        options.timeout,
        'subscription_succeeded hai phía',
      );
      return {
        value: true,
        detail: options.nextBaseUrl
          ? `web ký qua Next.js HTTP ${authCalls.nextHttpStatuses.join(',') || '?'} (${authCalls.web} lần), node ký ${authCalls.node} lần`
          : `ký trong tiến trình (--no-next): web ${authCalls.web} lần, node ${authCalls.node} lần`,
      };
    });
    if (!options.nextBaseUrl) {
      record(
        'Next.js ký kênh qua Route Handler',
        false,
        'bỏ qua vì --no-next; kết quả không đủ PASS',
      );
    }

    const exchange = async (
      seq: number,
      fromRole: 'web' | 'node',
      fromChannel: typeof webChannel,
      toChannel: typeof nodeChannel,
    ): Promise<string> => {
      const payload = buildProbePayload({
        probeId,
        seq,
        from: fromRole,
        to: fromRole === 'web' ? 'node' : 'web',
        kind: 'client-event',
        nonce: randomBytes(6).toString('hex'),
      });
      const received = waitForEvent(
        toChannel as unknown as Bindable,
        CLIENT_PROBE_EVENT,
        options.timeout,
        `sự kiện ${fromRole} seq=${seq}`,
      );
      // Tránh unhandled rejection nếu trigger ném lỗi trước khi await.
      received.catch(() => {});
      if (!fromChannel.trigger(CLIENT_PROBE_EVENT, payload)) {
        throw new Error('channel.trigger trả false (chưa đăng ký kênh?)');
      }
      const data = (await received) as ProbePayload;
      const problems = validateProbePayload(data, {
        probeId,
        seq,
        from: payload.from,
        to: payload.to,
        kind: 'client-event',
        nonce: payload.nonce,
      });
      if (problems.length > 0) throw new Error(problems.join('; '));
      return `seq=${seq}, metadata đủ, độ trễ ${probeLatencyMs(data) ?? '?'}ms`;
    };

    await step('sự kiện client Web -> Node kèm metadata', async () => ({
      value: true,
      detail: await exchange(1, 'web', webChannel, nodeChannel),
    }));
    await step('sự kiện client Node -> Web kèm metadata', async () => ({
      value: true,
      detail: await exchange(2, 'node', nodeChannel, webChannel),
    }));

    await step('sự kiện server tới cả Web và Node kèm metadata', async () => {
      const payload = buildProbePayload({
        probeId,
        seq: 3,
        from: 'server',
        to: 'both',
        kind: 'server-event',
        nonce: randomBytes(6).toString('hex'),
      });
      const webReceived = waitForEvent(
        webChannel as unknown as Bindable,
        SERVER_PROBE_EVENT,
        options.timeout,
        'sự kiện server phía Web',
      );
      const nodeReceived = waitForEvent(
        nodeChannel as unknown as Bindable,
        SERVER_PROBE_EVENT,
        options.timeout,
        'sự kiện server phía Node',
      );
      webReceived.catch(() => {});
      nodeReceived.catch(() => {});
      const status = await triggerServerEvent(
        config,
        channelName,
        SERVER_PROBE_EVENT,
        { ...payload },
      );
      for (const data of [
        (await webReceived) as ProbePayload,
        (await nodeReceived) as ProbePayload,
      ]) {
        const problems = validateProbePayload(data, {
          probeId,
          seq: 3,
          from: 'server',
          to: 'both',
          kind: 'server-event',
          nonce: payload.nonce,
        });
        if (problems.length > 0) throw new Error(problems.join('; '));
      }
      return {
        value: true,
        detail: `HTTP ${status}, cả hai phía nhận, metadata đủ`,
      };
    });

    await step('chữ ký kênh sai bị từ chối', async () => {
      const bad = createRealtimeClient(publicConfig, {
        authorizer: async () => ({
          auth: `${config.appKey}:${'0'.repeat(64)}`,
        }),
      });
      clients.push(bad);
      try {
        const badChannel = bad.subscribe(
          `private-pa007-negative-${randomBytes(6).toString('hex')}`,
        );
        // Pusher Cloud thật trả `pusher:error` (Invalid signature) trên
        // connection, trong khi server tương thích có thể trả
        // `pusher:subscription_error` trên channel. Chấp nhận cả hai tín
        // hiệu từ chối, nhưng vẫn bắt buộc không vào được kênh.
        const rejection = await Promise.race([
          waitForEvent(
            badChannel as unknown as Bindable,
            'pusher:subscription_error',
            options.timeout,
            'từ chối chữ ký sai',
          ).then(() => 'pusher:subscription_error'),
          waitForEvent(
            bad.connection as unknown as Bindable,
            'error',
            options.timeout,
            'từ chối chữ ký sai',
          ).then(() => 'pusher:error'),
        ]);
        if (badChannel.subscribed) {
          throw new Error('kênh chữ ký sai vẫn đăng ký được');
        }
        return {
          value: true,
          detail: `${rejection}, không vào được kênh`,
        };
      } finally {
        bad.disconnect();
      }
    });

    await step('ngắt và kết nối lại Node, ký kênh lại', async () => {
      const authBefore = authCalls.node;
      const socketBefore = node.connection.socket_id;
      node.disconnect();
      await waitUntil(
        () => node.connection.state === 'disconnected',
        options.timeout,
        'Node disconnected',
      );
      node.connect();
      await waitUntil(
        () => node.connection.state === 'connected' && nodeChannel.subscribed,
        options.timeout,
        'Node reconnect + resubscribe',
      );
      if (authCalls.node <= authBefore) {
        throw new Error('kết nối lại nhưng không ký kênh lại');
      }
      return {
        value: true,
        detail: `disconnected -> connected, ký kênh lại (${authBefore} -> ${authCalls.node} lần), socket_id ${node.connection.socket_id !== socketBefore ? 'đã đổi' : 'không đổi'} (giá trị đã ẩn)`,
      };
    });

    await step('trao đổi tiếp sau kết nối lại Web -> Node', async () => ({
      value: true,
      detail: await exchange(4, 'web', webChannel, nodeChannel),
    }));
  } finally {
    for (const client of clients) {
      try {
        client.disconnect();
      } catch {
        // Dọn dẹp best-effort.
      }
    }
  }

  const summary = summarizeChecks(checks);
  return {
    target: config.kind,
    status: summary.passed ? 'PASS' : 'FAIL',
    checks,
    authCalls,
    stateTransitions,
    durationMs: Date.now() - started,
  };
}

async function packageVersion(name: string): Promise<string> {
  try {
    const pkg = JSON.parse(
      await readFile(
        join(packageDir, 'node_modules', name, 'package.json'),
        'utf8',
      ),
    ) as { version?: string };
    return pkg.version ?? 'unknown';
  } catch {
    return 'unknown';
  }
}

async function main(): Promise<number> {
  const { env, source } = await loadEnv();
  const timeout = timeoutMs();
  const checkConfigOnly = process.argv.includes('--check-config');
  const noNext = process.argv.includes('--no-next');

  console.log(`PA-007 Pusher Cloud harness · nguồn cấu hình: ${source}`);
  for (const entry of pusherEnvStatus(env)) {
    console.log(`  ${entry.name}: ${entry.state}`);
  }
  const parsed = parsePusherConfig(env);
  console.log(
    parsed.ok
      ? 'Pusher Cloud: cấu hình hợp lệ về hình thức'
      : `Pusher Cloud: BLOCKED - ${parsed.problems.join('; ')}`,
  );
  if (checkConfigOnly) {
    console.log(
      parsed.ok
        ? 'Đủ 4 biến Pusher chuẩn. Chưa gọi mạng.'
        : 'Chưa đủ 4 biến Pusher chuẩn. Chưa gọi mạng.',
    );
    return parsed.ok ? 0 : 2;
  }
  if (!parsed.ok) {
    console.log(
      'BLOCKED: điền đủ PUSHER_APP_ID, PUSHER_KEY, PUSHER_SECRET, PUSHER_CLUSTER vào .env.local ở gốc repo (xem .env.example và packages/pusher-transport/README.md), bật Client Events cho app Pusher Cloud, rồi chạy lại. Không tự chuyển đích.',
    );
    return 2;
  }

  let nextServer: NextServer | undefined;
  let evidence: TargetEvidence;
  try {
    if (!noNext) {
      nextServer = await startNextServer(env, timeout);
      console.log('Next.js cục bộ đã sẵn sàng cho vai Web ký kênh.');
    }
    console.log('Chạy Pusher Cloud...');
    evidence = await runTarget(parsed.config, {
      env,
      timeout,
      nextBaseUrl: nextServer?.baseUrl,
    });
  } finally {
    nextServer?.stop();
  }

  const summary = sanitizeValue(
    {
      recordedAt: new Date().toISOString(),
      node: process.version,
      libraries: {
        'pusher-js': await packageVersion('pusher-js'),
        pusher: await packageVersion('pusher'),
      },
      nextChannelAuth: noNext ? 'skipped (--no-next)' : 'route-handler',
      target: evidence,
      passed: evidence.status === 'PASS',
    },
    { secrets: configSecrets(parsed.config) },
  );
  await mkdir(fixtureDir, { recursive: true });
  await writeFile(
    join(fixtureDir, 'summary.json'),
    `${JSON.stringify(summary, null, 2)}
`,
    'utf8',
  );

  const counts = summarizeChecks(evidence.checks);
  console.log(
    `${evidence.target}: ${evidence.status} (${counts.passedCount}/${counts.totalCount} check, ${evidence.durationMs}ms)`,
  );
  console.log('Bằng chứng đã lọc: fixtures/pa-007/summary.json');
  const passed = evidence.status === 'PASS';
  console.log(
    passed
      ? 'PA-007: PASS trên Pusher Cloud thật.'
      : 'PA-007: FAIL - xem check chưa đạt ở trên và summary.json đã lọc.',
  );
  return passed ? 0 : 1;
}

main()
  .then((code) => {
    process.exitCode = code;
  })
  .catch((error: unknown) => {
    console.error(
      `PA-007 harness lỗi: ${redactString(error instanceof Error ? error.message : String(error))}`,
    );
    process.exitCode = 1;
  });
