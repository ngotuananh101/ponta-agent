import { describe, expect, it } from 'vitest';
import { REALTIME_AUTH_ENDPOINT, webRealtimeOptions } from './realtime';

describe('webRealtimeOptions', () => {
  it('Cloud: cluster + TLS, ký kênh qua Route Handler của bản cài', () => {
    const options = webRealtimeOptions({
      kind: 'cloud',
      appKey: 'cloud-key-example',
      cluster: 'ap1',
    });
    expect(options.cluster).toBe('ap1');
    expect(options.forceTLS).toBe(true);
    const auth = options.channelAuthorization;
    if (!auth || !('endpoint' in auth))
      throw new Error('thiếu endpoint ký kênh');
    expect(auth.endpoint).toBe(REALTIME_AUTH_ENDPOINT);
    // Client không chọn đích: backend của bản cài quyết định cấu hình.
    expect(auth.params).toBeUndefined();
  });

  it('Custom: host/port/TLS/path, không chứa secret', () => {
    const options = webRealtimeOptions({
      kind: 'custom',
      appKey: 'custom-key-example',
      host: 'socket.example.com',
      port: 443,
      useTls: true,
      path: '/pusher',
    });
    expect(options.wsHost).toBe('socket.example.com');
    expect(options.wssPort).toBe(443);
    expect(options.wsPath).toBe('/pusher');
    const auth = options.channelAuthorization;
    if (!auth || !('endpoint' in auth))
      throw new Error('thiếu endpoint ký kênh');
    expect(auth.params).toBeUndefined();
    expect(JSON.stringify(options)).not.toContain('secret');
  });
});
