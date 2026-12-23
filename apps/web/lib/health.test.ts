import { describe, expect, it } from 'vitest';
import { healthPayload } from './health';

describe('healthPayload', () => {
  it('báo ok khi database sẵn sàng', () => {
    expect(healthPayload('ok')).toEqual({ status: 'ok', database: 'ok' });
  });
  it('không lộ chi tiết khi database lỗi', () => {
    expect(healthPayload('error')).toEqual({
      status: 'degraded',
      database: 'error',
    });
  });
});
