/**
 * Harness PA-068: secure session prototype over the owner's real Pusher
 * Cloud app (same 4 standard env vars as PA-007/D16). Web role signs its
 * private channel through the Next.js Route Handler; agent role signs in
 * process. Handshake and frames travel as client events; only ciphertext
 * frames carry the fake payload. Evidence summary is sanitized.
 *
 * Exit codes: 0 harness checks pass, 1 fail, 2 BLOCKED (missing config).
 * A harness pass is not by itself a PA-068 PASS: the full test matrix in
 * docs/spikes/PA-068.md decides that.
 */
import { type ChildProcess, spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { createServer } from 'node:net';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  createRealtimeClient,
  parsePusherConfig,
  pusherEnvStatus,
  REALTIME_SPIKE_ENV,
  toPublicConfig,
} from '@ponta/pusher-transport';
import { signChannel } from '@ponta/pusher-transport/server';
import {
  createIdentity,
  createPairingPayload,
  disposeIdentity,
  HandshakeInitiator,
  HandshakeResponder,
  initSecureTransport,
  measureFrameOverhead,
  type PendingHandshake,
  PinnedPeer,
  type SecureFrame,
  type SecureSession,
} from './index.js';
import {
  classifyHarnessError,
  classifyNextOutput,
  redactSensitiveText,
  sanitizeCheckDetail,
} from './pa068-harness.js';

const packageDir = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const repoRoot = resolve(packageDir, '..', '..');
const fixtureDir = join(packageDir, 'fixtures', 'pa-068');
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

async function loadEnv(): Promise<Env> {
  let fileEnv: Record<string, string> = {};
  try {
    fileEnv = parseDotEnv(await readFile(join(repoRoot, '.env.local'), 'utf8'));
  } catch {
    // Missing file is a normal BLOCKED state.
  }
  return { ...fileEnv, ...process.env };
}

const delay = (ms: number) => new Promise((r) => setTimeout(r, ms));

async function waitUntil(
  predicate: () => boolean,
  timeout: number,
  label: string,
): Promise<void> {
  const started = Date.now();
  while (!predicate()) {
    if (Date.now() - started > timeout)
      throw new Error(`timeout waiting ${label}`);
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
      reject(new Error(`timeout waiting ${label}`));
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
      resolvePort(typeof address === 'object' && address ? address.port : 0);
      server.close();
    });
  });
}

async function startNextServer(
  env: Env,
): Promise<{ baseUrl: string; stop: () => void }> {
  const port = await freePort();
  const childEnv: Record<string, string> = {};
  for (const name of ['PATH', 'HOME', 'TMPDIR', 'LANG']) {
    if (process.env[name]) childEnv[name] = process.env[name] as string;
  }
  for (const name of [
    'PUSHER_APP_ID',
    'PUSHER_KEY',
    'PUSHER_SECRET',
    'PUSHER_CLUSTER',
    'NEXT_PUBLIC_PUSHER_KEY',
    'NEXT_PUBLIC_PUSHER_CLUSTER',
  ]) {
    if (env[name]) childEnv[name] = env[name] as string;
  }
  childEnv[REALTIME_SPIKE_ENV] = '1';
  const child: ChildProcess = spawn(
    'pnpm',
    [
      '--filter',
      '@ponta/web',
      'exec',
      'next',
      'start',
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
  child.stdout?.on('data', (c: Buffer) => {
    output = (output + c.toString()).slice(-2000);
  });
  child.stderr?.on('data', (c: Buffer) => {
    output = (output + c.toString()).slice(-2000);
  });
  let exited = false;
  child.once('exit', () => {
    exited = true;
  });
  const baseUrl = `http://127.0.0.1:${port}`;
  const deadline = Date.now() + 60_000;
  for (;;) {
    if (exited) {
      // Never embed raw Next.js output: it can carry env/secret material.
      throw new Error(`Next.js exited early (${classifyNextOutput(output)})`);
    }
    try {
      await fetch(`${baseUrl}/api/health`, {
        signal: AbortSignal.timeout(2_000),
      });
      break;
    } catch {
      if (Date.now() > deadline)
        throw new Error('Next.js not ready in 60s (run pnpm build first)');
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

interface Check {
  name: string;
  passed: boolean;
  detail: string;
}

async function main(): Promise<number> {
  const timeout = 20_000;
  const env = await loadEnv();
  const status = pusherEnvStatus(env);
  console.log(
    `PA-068 config: ${status.map((s) => `${s.name}=${s.state}`).join(' ')}`,
  );
  const parsed = parsePusherConfig(env);
  if (!parsed.ok) {
    console.log(`BLOCKED: ${redactSensitiveText(parsed.problems.join('; '))}`);
    return 2;
  }
  if (process.argv.includes('--check-config')) {
    console.log('config ok');
    return 0;
  }
  const config = parsed.config;
  await initSecureTransport();

  const checks: Check[] = [];
  const record = (name: string, passed: boolean, detail: string) => {
    // Fixture gate (I6): failures keep only a fixed label, successes are
    // redacted. Raw error messages never reach the fixture or the log.
    const safeDetail = sanitizeCheckDetail(detail, passed);
    checks.push({ name, passed, detail: safeDetail });
    console.log(`  ${passed ? '✓' : '✗'} ${name}: ${safeDetail}`);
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
      record(name, false, classifyHarnessError(error));
      return undefined;
    }
  };

  const channelName = `private-pa068-${randomBytes(8).toString('hex')}`;
  const context = `pa068:${channelName}`;
  // Pairing: identities + out-of-band fingerprint confirmation + pinning.
  const webIdentity = createIdentity();
  const agentIdentity = createIdentity();
  const webPinOfAgent = new PinnedPeer();
  const agentPinOfWeb = new PinnedPeer();
  const agentPayload = createPairingPayload(agentIdentity, 'agent', context);
  const webPayload = createPairingPayload(webIdentity, 'web', context);
  webPinOfAgent.pin(agentPayload, agentPayload.fingerprint);
  agentPinOfWeb.pin(webPayload, webPayload.fingerprint);
  let replacementRejected = false;
  try {
    const rogue = createIdentity();
    const roguePayload = createPairingPayload(rogue, 'agent', context);
    webPinOfAgent.pin(roguePayload, roguePayload.fingerprint);
    disposeIdentity(rogue);
  } catch {
    replacementRejected = true;
  }
  record(
    'pairing fingerprint + pin, replacement key rejected',
    replacementRejected,
    'both ends pinned after fingerprint confirmation; rogue agent key refused',
  );

  const next = await startNextServer(env);
  const publicConfig = toPublicConfig(config);
  const authStatuses: number[] = [];
  const makeWeb = () =>
    createRealtimeClient(publicConfig, {
      authorizer: async (params) => {
        const response = await fetch(`${next.baseUrl}/api/realtime/auth`, {
          method: 'POST',
          headers: { 'content-type': 'application/x-www-form-urlencoded' },
          body: new URLSearchParams({
            socket_id: params.socketId,
            channel_name: params.channelName,
          }),
          signal: AbortSignal.timeout(timeout),
        });
        authStatuses.push(response.status);
        if (!response.ok)
          throw new Error(`Next.js auth HTTP ${response.status}`);
        return (await response.json()) as { auth: string };
      },
    });
  const makeAgent = () =>
    createRealtimeClient(publicConfig, {
      authorizer: async (params) =>
        signChannel(config, params.socketId, params.channelName),
    });

  let web = makeWeb();
  let agent = makeAgent();
  let webSession: SecureSession | undefined;
  let agentSession: SecureSession | undefined;
  const started = Date.now();
  let handshakeMs = 0;
  let dataMs = 0;
  let oldFrame: SecureFrame | undefined;

  const runHandshake = async (
    webChannel: ReturnType<typeof web.subscribe>,
    agentChannel: ReturnType<typeof agent.subscribe>,
  ): Promise<{ web: SecureSession; agent: SecureSession }> => {
    const initiator = new HandshakeInitiator({
      identity: webIdentity,
      role: 'web',
      peerPin: webPinOfAgent,
      context,
    });
    const responder = new HandshakeResponder({
      identity: agentIdentity,
      role: 'agent',
      peerPin: agentPinOfWeb,
      context,
    });
    const responsePromise = waitForEvent(
      webChannel as unknown as Bindable,
      'client-pa068-response',
      timeout,
      'handshake response',
    );
    responsePromise.catch(() => {});
    const helloPromise = waitForEvent(
      agentChannel as unknown as Bindable,
      'client-pa068-hello',
      timeout,
      'handshake hello',
    );
    helloPromise.catch(() => {});
    const t0 = Date.now();
    if (!webChannel.trigger('client-pa068-hello', initiator.hello())) {
      throw new Error('web trigger hello returned false');
    }
    const hello = (await helloPromise) as Parameters<
      HandshakeResponder['acceptHello']
    >[0];
    const accepted = responder.acceptHello(hello);
    const pending: PendingHandshake = accepted.pending;
    const finishPromise = waitForEvent(
      agentChannel as unknown as Bindable,
      'client-pa068-finish',
      timeout,
      'handshake finish',
    );
    finishPromise.catch(() => {});
    if (!agentChannel.trigger('client-pa068-response', accepted.response)) {
      throw new Error('agent trigger response returned false');
    }
    const response = (await responsePromise) as Parameters<
      HandshakeInitiator['acceptResponse']
    >[0];
    const finished = initiator.acceptResponse(response);
    if (!webChannel.trigger('client-pa068-finish', finished.finish)) {
      throw new Error('web trigger finish returned false');
    }
    const finish = (await finishPromise) as Parameters<
      PendingHandshake['complete']
    >[0];
    const agentSess = pending.complete(finish);
    handshakeMs = Date.now() - t0;
    return { web: finished.session, agent: agentSess };
  };

  try {
    await step(
      'connect + subscribe private channel (web via Next.js auth)',
      async () => {
        await waitUntil(
          () =>
            web.connection.state === 'connected' &&
            agent.connection.state === 'connected',
          timeout,
          'connected',
        );
        return { value: true, detail: 'both connected to Pusher Cloud' };
      },
    );
    let webChannel = web.subscribe(channelName);
    let agentChannel = agent.subscribe(channelName);
    await step('channel subscription both ends', async () => {
      await waitUntil(
        () => webChannel.subscribed && agentChannel.subscribed,
        timeout,
        'subscribed',
      );
      return {
        value: true,
        detail: `web auth via Next.js HTTP ${authStatuses.join(',')}`,
      };
    });

    const sessions = await step(
      'mutual handshake + key confirmation over relay',
      async () => {
        const s = await runHandshake(webChannel, agentChannel);
        return {
          value: s,
          detail: `handshake ${handshakeMs}ms, sessions established both ends`,
        };
      },
    );
    if (sessions) {
      webSession = sessions.web;
      agentSession = sessions.agent;
    }

    if (webSession && agentSession) {
      const marker = `pa068-fake-${randomBytes(6).toString('hex')}`;
      await step(
        'encrypted data web->agent, plaintext absent from frame',
        async () => {
          const frame = (webSession as SecureSession).encryptText(marker);
          oldFrame = frame;
          if (JSON.stringify(frame).includes(marker))
            throw new Error('plaintext in frame');
          const received = waitForEvent(
            agentChannel as unknown as Bindable,
            'client-pa068-frame',
            timeout,
            'frame web->agent',
          );
          received.catch(() => {});
          const t0 = Date.now();
          if (!webChannel.trigger('client-pa068-frame', frame))
            throw new Error('trigger false');
          const got = (await received) as SecureFrame;
          dataMs = Date.now() - t0;
          const text = (agentSession as SecureSession).decryptText(got);
          if (text !== marker) throw new Error('decrypted text mismatch');
          return {
            value: true,
            detail: `decrypted ok, one-way ${dataMs}ms, frame ${JSON.stringify(frame).length}B JSON`,
          };
        },
      );
      await step('encrypted data agent->web', async () => {
        const frame = (agentSession as SecureSession).encryptText(
          `${marker}-reply`,
        );
        const received = waitForEvent(
          webChannel as unknown as Bindable,
          'client-pa068-frame',
          timeout,
          'frame agent->web',
        );
        received.catch(() => {});
        if (!agentChannel.trigger('client-pa068-frame', frame))
          throw new Error('trigger false');
        const got = (await received) as SecureFrame;
        if (
          (webSession as SecureSession).decryptText(got) !== `${marker}-reply`
        ) {
          throw new Error('decrypted reply mismatch');
        }
        return { value: true, detail: 'reply decrypted ok' };
      });
      await step(
        'tampered frame rejected, receive state not advanced',
        async () => {
          const frame = (webSession as SecureSession).encryptText(
            `${marker}-tamper`,
          );
          const tampered: SecureFrame = {
            ...frame,
            ciphertext: `${frame.ciphertext.slice(0, -4)}AAAA`,
          };
          let rejected = false;
          try {
            (agentSession as SecureSession).decryptText(tampered);
          } catch {
            rejected = true;
          }
          if (!rejected) throw new Error('tampered frame accepted');
          if (
            (agentSession as SecureSession).decryptText(frame) !==
            `${marker}-tamper`
          ) {
            throw new Error('valid frame after tamper failed');
          }
          return {
            value: true,
            detail: 'tamper refused, original seq still accepted',
          };
        },
      );
      await step('replay of accepted frame rejected', async () => {
        let rejected = false;
        try {
          (agentSession as SecureSession).decryptText(oldFrame as SecureFrame);
        } catch {
          rejected = true;
        }
        if (!rejected) throw new Error('replay accepted');
        return { value: true, detail: 'old seq refused' };
      });
    }

    // Reconnect: fresh clients, fresh handshake, old frame must fail.
    await step(
      'reconnect with fresh session; old-session frame rejected',
      async () => {
        webSession?.close();
        agentSession?.close();
        web.disconnect();
        agent.disconnect();
        await delay(500);
        web = makeWeb();
        agent = makeAgent();
        await waitUntil(
          () =>
            web.connection.state === 'connected' &&
            agent.connection.state === 'connected',
          timeout,
          'reconnected',
        );
        webChannel = web.subscribe(channelName);
        agentChannel = agent.subscribe(channelName);
        await waitUntil(
          () => webChannel.subscribed && agentChannel.subscribed,
          timeout,
          'resubscribed',
        );
        const s = await runHandshake(webChannel, agentChannel);
        webSession = s.web;
        agentSession = s.agent;
        let oldRejected = false;
        try {
          agentSession.decryptText(oldFrame as SecureFrame);
        } catch {
          oldRejected = true;
        }
        if (!oldRejected)
          throw new Error('old-session frame accepted in new session');
        const frame = webSession.encryptText('pa068-after-reconnect');
        const received = waitForEvent(
          agentChannel as unknown as Bindable,
          'client-pa068-frame',
          timeout,
          'frame after reconnect',
        );
        received.catch(() => {});
        if (!webChannel.trigger('client-pa068-frame', frame))
          throw new Error('trigger false');
        const got = (await received) as SecureFrame;
        if (agentSession.decryptText(got) !== 'pa068-after-reconnect') {
          throw new Error('post-reconnect decrypt mismatch');
        }
        return {
          value: true,
          detail: `new handshake ${handshakeMs}ms, old frame refused, data ok`,
        };
      },
    );
  } finally {
    webSession?.close();
    agentSession?.close();
    web.disconnect();
    agent.disconnect();
    next.stop();
    disposeIdentity(webIdentity);
    disposeIdentity(agentIdentity);
  }

  // Overhead from real frames of a local throwaway session (same code path).
  const localWeb = createIdentity();
  const localAgent = createIdentity();
  const lp1 = new PinnedPeer();
  const lp2 = new PinnedPeer();
  const la = createPairingPayload(localAgent, 'agent', 'pa068:overhead');
  const lw = createPairingPayload(localWeb, 'web', 'pa068:overhead');
  lp1.pin(la, la.fingerprint);
  lp2.pin(lw, lw.fingerprint);
  const li = new HandshakeInitiator({
    identity: localWeb,
    role: 'web',
    peerPin: lp1,
    context: 'pa068:overhead',
  });
  const lr = new HandshakeResponder({
    identity: localAgent,
    role: 'agent',
    peerPin: lp2,
    context: 'pa068:overhead',
  });
  const lacc = lr.acceptHello(li.hello());
  const lfin = li.acceptResponse(lacc.response);
  const lagent = lacc.pending.complete(lfin.finish);
  const overhead = [0, 100, 1000, 5000].map((n) =>
    measureFrameOverhead(lfin.session.encrypt(new Uint8Array(n)), n),
  );
  lfin.session.close();
  lagent.close();
  disposeIdentity(localWeb);
  disposeIdentity(localAgent);
  record(
    'frame overhead measured',
    overhead.every((o) => o.overheadBytes > 0),
    overhead
      .map(
        (o) =>
          `${o.plaintextBytes}B->${o.frameJsonBytes}B JSON (+${o.overheadBytes})`,
      )
      .join(', '),
  );

  const passed = checks.every((c) => c.passed);
  const summary = {
    task: 'PA-068',
    date: new Date().toISOString().slice(0, 10),
    target: 'pusher-cloud',
    status: passed ? 'HARNESS_PASS' : 'HARNESS_FAIL',
    checks,
    handshakeMs,
    dataMs,
    durationMs: Date.now() - started,
    overhead,
    note: 'Fake data only. No secrets, channel name, socket ids or keys recorded. Harness pass alone is not PA-068 PASS.',
  };
  await mkdir(fixtureDir, { recursive: true });
  await writeFile(
    join(fixtureDir, 'summary.json'),
    `${JSON.stringify(summary, null, 2)}\n`,
  );
  console.log(
    `PA-068 harness ${passed ? 'PASS' : 'FAIL'} ${checks.filter((c) => c.passed).length}/${checks.length}`,
  );
  return passed ? 0 : 1;
}

main()
  .then((code) => process.exit(code))
  .catch((error) => {
    console.error(`PA-068 harness error: ${classifyHarnessError(error)}`);
    process.exit(1);
  });
