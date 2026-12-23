/**
 * Client realtime dùng chung cho Web và Node (PA-007, tiền thân PA-016):
 * một factory pusher-js cho cả Pusher Cloud và Custom, không phân nhánh
 * theo thương hiệu server. Client chỉ thấy cấu hình công khai; chữ ký kênh
 * do backend (Next.js) cấp qua endpoint hoặc custom handler. Client không
 * chọn đích: backend của bản cài quyết định cấu hình đang dùng.
 */
import PusherModule, { type Options } from 'pusher-js';

// pusher-js 8.6 khai báo type dạng namespace CJS nhưng runtime (Node và
// bundler trình duyệt) đều cho default export là class Pusher.
type PusherClass = typeof PusherModule.default;
const Pusher = PusherModule as unknown as PusherClass;

import type { PublicRealtimeConfig } from './config.js';

export interface ChannelAuthParams {
  socketId: string;
  channelName: string;
}

export interface ChannelAuthResponse {
  auth: string;
  channel_data?: string;
}

/** Hàm xin chữ ký kênh, ví dụ gọi Route Handler của Next.js. */
export type ChannelAuthorizer = (
  params: ChannelAuthParams,
) => Promise<ChannelAuthResponse>;

export type ChannelAuthorization =
  { endpoint: string } | { authorizer: ChannelAuthorizer };

/**
 * Dựng options pusher-js từ cấu hình công khai.
 *
 * - Cloud: cluster + TLS bắt buộc.
 * - Custom: wsHost/wsPort/wssPort/forceTLS/wsPath; `cluster` là giá trị giả
 *   vì pusher-js yêu cầu trường này, server tự host bỏ qua nó.
 * - Chỉ transport WebSocket, tắt stats để không gửi số đo ra ngoài.
 */
export function buildClientOptions(
  config: PublicRealtimeConfig,
  authorization: ChannelAuthorization,
): Options {
  const channelAuthorization: Options['channelAuthorization'] =
    'endpoint' in authorization
      ? {
          endpoint: authorization.endpoint,
          transport: 'ajax',
        }
      : {
          customHandler: (params, callback) => {
            authorization
              .authorizer({
                socketId: params.socketId,
                channelName: params.channelName,
              })
              .then((data) => callback(null, data))
              .catch((error: unknown) =>
                callback(
                  error instanceof Error ? error : new Error(String(error)),
                  null,
                ),
              );
          },
        };

  const base: Options = {
    cluster: config.kind === 'cloud' ? config.cluster : 'mt1',
    forceTLS: config.kind === 'cloud' ? true : config.useTls,
    enabledTransports: ['ws'],
    disableStats: true,
    channelAuthorization,
  };
  if (config.kind === 'custom') {
    base.wsHost = config.host;
    base.wsPort = config.port;
    base.wssPort = config.port;
    if (config.path) base.wsPath = config.path;
  }
  return base;
}

/** Tạo client pusher-js cho Web hoặc Node từ cùng một cấu hình công khai. */
export function createRealtimeClient(
  config: PublicRealtimeConfig,
  authorization: ChannelAuthorization,
): RealtimeClient {
  return new Pusher(config.appKey, buildClientOptions(config, authorization));
}

export type { Options as PusherClientOptions };
export type RealtimeClient = InstanceType<PusherClass>;
