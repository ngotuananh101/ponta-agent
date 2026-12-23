import { describe, expect, it } from 'vitest';
import { buildClientOptions } from './client.js';
import {
  parsePusherConfig,
  pusherEnvStatus,
  toPublicConfig,
  validateCustomConfig,
} from './config.js';

const cloudEnv = {
  PUSHER_APP_ID: '1234567',
  PUSHER_KEY: 'cloud-key-example',
  PUSHER_SECRET: 'cloud-secret-example',
  PUSHER_CLUSTER: 'ap1',
};

describe('parsePusherConfig (PA-007, D16)', () => {
  it('thiếu cấu hình thì không ok và nêu tên biến chuẩn, không lộ giá trị', () => {
    const parsed = parsePusherConfig({ PUSHER_SECRET: 'must-not-appear' });
    expect(parsed.ok).toBe(false);
    if (!parsed.ok) {
      expect(parsed.problems.join(' ')).toContain('PUSHER_APP_ID');
      expect(parsed.problems.join(' ')).toContain('PUSHER_KEY');
      expect(parsed.problems.join(' ')).toContain('PUSHER_CLUSTER');
      expect(parsed.problems.join(' ')).not.toContain('must-not-appear');
    }
  });

  it('chỉ Pusher Cloud là đủ: đủ 4 biến chuẩn thì ok, không cần tự host', () => {
    const parsed = parsePusherConfig(cloudEnv);
    expect(parsed.ok).toBe(true);
    if (parsed.ok) {
      expect(parsed.config).toEqual({
        kind: 'cloud',
        appId: '1234567',
        appKey: 'cloud-key-example',
        appSecret: 'cloud-secret-example',
        cluster: 'ap1',
      });
    }
  });

  it('bỏ qua hẳn tên biến tiền tố cũ PONTA_PA007_*', () => {
    const parsed = parsePusherConfig({
      PONTA_PA007_CLOUD_APP_ID: '1234567',
      PONTA_PA007_CLOUD_APP_KEY: 'cloud-key-example',
      PONTA_PA007_CLOUD_APP_SECRET: 'cloud-secret-example',
      PONTA_PA007_CLOUD_CLUSTER: 'ap1',
      PONTA_PA007_CUSTOM_HOST: 'socket.example.com',
    });
    expect(parsed.ok).toBe(false);
    if (!parsed.ok) {
      expect(parsed.problems.join(' ')).toContain('PUSHER_APP_ID');
    }
  });

  it('chấp nhận alias NEXT_PUBLIC_PUSHER_KEY/CLUSTER thay cho key/cluster', () => {
    const parsed = parsePusherConfig({
      PUSHER_APP_ID: '1234567',
      NEXT_PUBLIC_PUSHER_KEY: 'cloud-key-example',
      PUSHER_SECRET: 'cloud-secret-example',
      NEXT_PUBLIC_PUSHER_CLUSTER: 'ap1',
    });
    expect(parsed.ok).toBe(true);
    if (parsed.ok && parsed.config.kind === 'cloud') {
      expect(parsed.config.appKey).toBe('cloud-key-example');
      expect(parsed.config.cluster).toBe('ap1');
    }
  });

  it('từ chối cluster sai hình thức và giá trị chứa khoảng trắng', () => {
    expect(parsePusherConfig({ ...cloudEnv, PUSHER_CLUSTER: 'ap 1!' }).ok).toBe(
      false,
    );
    expect(parsePusherConfig({ ...cloudEnv, PUSHER_KEY: 'a b' }).ok).toBe(
      false,
    );
  });

  it('trạng thái env chỉ gồm 4 biến chuẩn, chỉ set/empty', () => {
    const status = pusherEnvStatus(cloudEnv);
    expect(status.map((entry) => entry.name)).toEqual([
      'PUSHER_APP_ID',
      'PUSHER_KEY',
      'PUSHER_SECRET',
      'PUSHER_CLUSTER',
    ]);
    expect(status.every((entry) => entry.state === 'set')).toBe(true);
    expect(pusherEnvStatus({}).every((entry) => entry.state === 'empty')).toBe(
      true,
    );
    expect(JSON.stringify(status)).not.toContain('cloud-key-example');
    // Alias NEXT_PUBLIC_* cũng tính là set cho biến chuẩn tương ứng.
    const aliasStatus = pusherEnvStatus({ NEXT_PUBLIC_PUSHER_KEY: 'x' });
    expect(
      aliasStatus.find((entry) => entry.name === 'PUSHER_KEY')?.state,
    ).toBe('set');
  });
});

describe('validateCustomConfig (kiến trúc tự host, không bắt buộc ở PA-007)', () => {
  const customInput = {
    appId: 'ponta-app',
    appKey: 'custom-key-example',
    appSecret: 'custom-secret-example',
    host: 'socket.example.com',
    port: '443',
    useTls: 'true',
    path: '/pusher/',
  };

  it('nhận cấu hình Custom và chuẩn hóa path', () => {
    const parsed = validateCustomConfig(customInput);
    expect(parsed.ok).toBe(true);
    if (parsed.ok && parsed.config.kind === 'custom') {
      expect(parsed.config.port).toBe(443);
      expect(parsed.config.useTls).toBe(true);
      expect(parsed.config.path).toBe('/pusher');
    } else {
      throw new Error('custom config phải hợp lệ');
    }
  });

  it('từ chối host kèm scheme/port, port sai và useTls sai', () => {
    for (const patch of [
      { host: 'wss://socket.example.com' },
      { host: 'socket.example.com:443' },
      { port: '0' },
      { port: 'abc' },
      { useTls: 'maybe' },
      { path: 'pusher?x=1' },
    ]) {
      expect(validateCustomConfig({ ...customInput, ...patch }).ok).toBe(false);
    }
  });
});

describe('toPublicConfig + buildClientOptions', () => {
  it('cấu hình công khai Cloud không chứa appId/secret', () => {
    const parsed = parsePusherConfig(cloudEnv);
    if (!parsed.ok) throw new Error('cloud phải hợp lệ');
    const publicConfig = toPublicConfig(parsed.config);
    expect(publicConfig).toEqual({
      kind: 'cloud',
      appKey: 'cloud-key-example',
      cluster: 'ap1',
    });
    const options = buildClientOptions(publicConfig, {
      endpoint: '/api/realtime/auth',
    });
    expect(options.cluster).toBe('ap1');
    expect(options.forceTLS).toBe(true);
    expect(options.enabledTransports).toEqual(['ws']);
    expect(options.disableStats).toBe(true);
    const auth = options.channelAuthorization;
    if (!auth || !('endpoint' in auth)) throw new Error('thiếu endpoint');
    // Client không chọn đích: đích do backend của bản cài quyết định.
    expect(auth.params).toBeUndefined();
    expect(JSON.stringify(options)).not.toContain('cloud-secret-example');
    expect(JSON.stringify(options)).not.toContain('1234567');
  });

  it('options Custom dùng wsHost/port/TLS/path, cluster giả cho pusher-js', () => {
    const parsed = validateCustomConfig({
      appId: 'ponta-app',
      appKey: 'custom-key-example',
      appSecret: 'custom-secret-example',
      host: 'socket.example.com',
      port: '443',
      useTls: 'true',
      path: '/pusher/',
    });
    if (!parsed.ok) throw new Error('custom phải hợp lệ');
    const options = buildClientOptions(toPublicConfig(parsed.config), {
      authorizer: async () => ({ auth: 'key:signature' }),
    });
    expect(options.wsHost).toBe('socket.example.com');
    expect(options.wsPort).toBe(443);
    expect(options.wssPort).toBe(443);
    expect(options.forceTLS).toBe(true);
    expect(options.wsPath).toBe('/pusher');
    expect(JSON.stringify(options)).not.toContain('custom-secret-example');
  });
});
