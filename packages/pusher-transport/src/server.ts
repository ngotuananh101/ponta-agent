/**
 * Phía backend ký kênh bằng thư viện `pusher` (Next.js Route Handler và
 * harness PA-007 dùng chung). Secret chỉ nằm ở đây, không xuống client.
 *
 * File này là entry riêng (`@ponta/pusher-transport/server`) để bundler phía
 * trình duyệt không kéo thư viện server vào bundle Web.
 */
import Pusher from 'pusher';
import type { RealtimeConfig } from './config.js';

export type PusherServerOptions =
  | {
      appId: string;
      key: string;
      secret: string;
      cluster: string;
      useTLS: true;
    }
  | {
      appId: string;
      key: string;
      secret: string;
      host: string;
      port: string;
      useTLS: boolean;
    };

/** Options thư viện `pusher` cho từng đích; chứa secret, không được log. */
export function buildServerOptions(
  config: RealtimeConfig,
): PusherServerOptions {
  if (config.kind === 'cloud') {
    return {
      appId: config.appId,
      key: config.appKey,
      secret: config.appSecret,
      cluster: config.cluster,
      useTLS: true,
    };
  }
  return {
    appId: config.appId,
    key: config.appKey,
    secret: config.appSecret,
    host: config.host,
    port: String(config.port),
    useTLS: config.useTls,
  };
}

export function createServerPusher(config: RealtimeConfig): Pusher {
  return new Pusher(buildServerOptions(config));
}

const SOCKET_ID = /^\d+\.\d+$/;
const PRIVATE_CHANNEL = /^private-[A-Za-z0-9_=@,.;-]+$/;

/**
 * Kiểm tra hình thức yêu cầu ký kênh trước khi ký. PA-007 chỉ ký kênh
 * private thường; kênh presence/encrypted và kênh public bị từ chối ở đây.
 * Kiểm tra quyền của chủ/thiết bị thuộc PA-030, không nằm trong spike này.
 */
export function validateChannelAuthRequest(
  socketId: unknown,
  channelName: unknown,
): string | undefined {
  if (typeof socketId !== 'string' || !SOCKET_ID.test(socketId)) {
    return 'socket_id không hợp lệ';
  }
  if (
    typeof channelName !== 'string' ||
    channelName.length > 200 ||
    !PRIVATE_CHANNEL.test(channelName) ||
    channelName.startsWith('private-encrypted-')
  ) {
    return 'channel_name phải là kênh private hợp lệ';
  }
  return undefined;
}

export interface SignedChannel {
  auth: string;
}

/** Ký đăng ký kênh private bằng thư viện `pusher`. Ném lỗi nếu đầu vào sai. */
export function signChannel(
  config: RealtimeConfig,
  socketId: string,
  channelName: string,
): SignedChannel {
  const problem = validateChannelAuthRequest(socketId, channelName);
  if (problem) throw new Error(problem);
  const signed = createServerPusher(config).authorizeChannel(
    socketId,
    channelName,
  );
  return { auth: signed.auth };
}

/**
 * Phát sự kiện từ server qua HTTP API của đích (Cloud hoặc Custom) để kiểm
 * chứng appId/secret/host phía server trong PA-007.
 */
export async function triggerServerEvent(
  config: RealtimeConfig,
  channelName: string,
  eventName: string,
  data: Record<string, unknown>,
): Promise<number> {
  const problem = validateChannelAuthRequest('1.1', channelName);
  if (problem) throw new Error(problem);
  if (
    !/^[A-Za-z0-9_=@,.;-]+$/.test(eventName) ||
    eventName.startsWith('client-')
  ) {
    throw new Error('event_name phía server không hợp lệ');
  }
  const response = await createServerPusher(config).trigger(
    channelName,
    eventName,
    data,
  );
  return response.status;
}
