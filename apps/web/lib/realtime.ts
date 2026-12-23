/**
 * Client realtime phía Web (PA-007): pusher-js qua factory dùng chung với
 * Node trong `@ponta/pusher-transport`. Trình duyệt chỉ nhận cấu hình công
 * khai; chữ ký kênh private xin từ Route Handler `/api/realtime/auth` của
 * chính bản cài (thư viện `pusher` phía server, secret không xuống client).
 */
import {
  buildClientOptions,
  createRealtimeClient,
  type PublicRealtimeConfig,
  type RealtimeClient,
} from '@ponta/pusher-transport';

export const REALTIME_AUTH_ENDPOINT = '/api/realtime/auth';

/** Options pusher-js cho Web; tách riêng để test không cần trình duyệt. */
export function webRealtimeOptions(config: PublicRealtimeConfig) {
  return buildClientOptions(config, { endpoint: REALTIME_AUTH_ENDPOINT });
}

export function createWebRealtimeClient(
  config: PublicRealtimeConfig,
): RealtimeClient {
  return createRealtimeClient(config, { endpoint: REALTIME_AUTH_ENDPOINT });
}

export type { PublicRealtimeConfig, RealtimeClient };
