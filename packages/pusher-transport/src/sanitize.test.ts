import { describe, expect, it } from 'vitest';
import { redactString, sanitizeValue } from './sanitize.js';

const secrets = ['cloud-secret-example', 'socket.example.com', 'ap1'];

describe('sanitize bằng chứng PA-007', () => {
  it('xóa secret, host, cluster và chữ ký kênh khỏi chuỗi', () => {
    const out = redactString(
      'secret=cloud-secret-example host=socket.example.com cluster=ap1 ' +
        `auth=cloud-key:${'a'.repeat(64)} socket=123456.789012`,
      { secrets },
    );
    expect(out).not.toContain('cloud-secret-example');
    expect(out).not.toContain('socket.example.com');
    expect(out).not.toContain('a'.repeat(64));
    expect(out).not.toContain('123456.789012');
  });

  it('giữ metadata probe, ẩn khóa nhạy cảm trong object', () => {
    const out = sanitizeValue(
      {
        target: 'cloud',
        appSecret: 'cloud-secret-example',
        host: 'socket.example.com',
        socketId: '123456.789012',
        checks: [{ name: 'web-to-node', passed: true, latencyMs: 42 }],
        metadata: { seq: 1, from: 'web', to: 'node' },
      },
      { secrets },
    ) as Record<string, unknown>;
    expect(out.appSecret).toBe('[redacted]');
    expect(out.host).toBe('[redacted]');
    expect(out.socketId).toBe('[redacted]');
    expect(out.checks).toEqual([
      { name: 'web-to-node', passed: true, latencyMs: 42 },
    ]);
    expect(out.metadata).toEqual({ seq: 1, from: 'web', to: 'node' });
    expect(JSON.stringify(out)).not.toContain('cloud-secret-example');
  });
});
