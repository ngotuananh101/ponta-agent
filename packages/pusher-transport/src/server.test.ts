import { createHmac } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import type { RealtimeConfig } from './config.js';
import {
  buildServerOptions,
  signChannel,
  validateChannelAuthRequest,
} from './server.js';

const cloud: RealtimeConfig = {
  kind: 'cloud',
  appId: '1234567',
  appKey: 'cloud-key-example',
  appSecret: 'cloud-secret-example',
  cluster: 'ap1',
};

const custom: RealtimeConfig = {
  kind: 'custom',
  appId: 'ponta-app',
  appKey: 'custom-key-example',
  appSecret: 'custom-secret-example',
  host: 'socket.example.com',
  port: 6001,
  useTls: false,
};

describe('signChannel (thư viện pusher)', () => {
  it('ký kênh private đúng định dạng appKey:HMAC-SHA256(socket:channel)', () => {
    const signed = signChannel(cloud, '1234.5678', 'private-pa007-probe');
    const expected = createHmac('sha256', 'cloud-secret-example')
      .update('1234.5678:private-pa007-probe')
      .digest('hex');
    expect(signed.auth).toBe(`cloud-key-example:${expected}`);
  });

  it('cùng quy trình ký cho Custom, secret khác cho chữ ký khác', () => {
    const signed = signChannel(custom, '1234.5678', 'private-pa007-probe');
    expect(signed.auth.startsWith('custom-key-example:')).toBe(true);
    expect(signed.auth).not.toContain('custom-secret-example');
  });

  it('từ chối socket_id sai, kênh public/presence/encrypted', () => {
    expect(validateChannelAuthRequest('abc', 'private-x')).toBeDefined();
    expect(validateChannelAuthRequest('1.2', 'public-x')).toBeDefined();
    expect(validateChannelAuthRequest('1.2', 'presence-x')).toBeDefined();
    expect(
      validateChannelAuthRequest('1.2', 'private-encrypted-x'),
    ).toBeDefined();
    expect(
      validateChannelAuthRequest('1.2', 'private-pa007-x'),
    ).toBeUndefined();
    expect(() => signChannel(cloud, 'abc', 'private-x')).toThrow();
  });
});

describe('buildServerOptions', () => {
  it('Cloud dùng cluster + TLS, Custom dùng host/port/TLS', () => {
    expect(buildServerOptions(cloud)).toEqual({
      appId: '1234567',
      key: 'cloud-key-example',
      secret: 'cloud-secret-example',
      cluster: 'ap1',
      useTLS: true,
    });
    expect(buildServerOptions(custom)).toEqual({
      appId: 'ponta-app',
      key: 'custom-key-example',
      secret: 'custom-secret-example',
      host: 'socket.example.com',
      port: '6001',
      useTLS: false,
    });
  });
});
