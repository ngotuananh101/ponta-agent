/**
 * Ký kênh private cho spike PA-007/PA-068 bằng thư viện `pusher` phía Next.js.
 *
 * Đây là cổng spike, không phải cơ chế phân quyền sản phẩm: route chỉ hoạt
 * động khi harness đặt `REALTIME_SPIKE_ENABLED=1` cho tiến trình Next.js
 * cục bộ của nó, chỉ ký kênh `private-pa007-*`/`private-pa068-*` của harness và đọc cấu hình
 * Pusher Cloud từ 4 biến chuẩn phía server (`PUSHER_APP_ID`, `PUSHER_KEY`,
 * `PUSHER_SECRET`, `PUSHER_CLUSTER`). Client không chọn đích. Kiểm tra
 * phiên đăng nhập, vai trò tab và phiếu ngắn hạn thuộc PA-030; khi đó
 * route này phải được thay bằng cơ chế đó, không mở rộng cổng spike thành
 * đường ký kênh thường trực.
 */
import { parsePusherConfig, REALTIME_SPIKE_ENV } from '@ponta/pusher-transport';
import { signChannel } from '@ponta/pusher-transport/server';

export const dynamic = 'force-dynamic';
export const runtime = 'nodejs';

const SPIKE_CHANNEL = /^private-pa0(?:07|68)-[A-Za-z0-9-]+$/;

export async function POST(request: Request) {
  // Spike gate is localhost-only: even if the env leaks into a deployment,
  // remote callers never get a channel signature from this route.
  const host = new URL(request.url).hostname;
  if (
    process.env[REALTIME_SPIKE_ENV] !== '1' ||
    !['127.0.0.1', 'localhost', '::1'].includes(host)
  ) {
    return Response.json({ error: 'not_found' }, { status: 404 });
  }

  let socketId: unknown;
  let channelName: unknown;
  const contentType = request.headers.get('content-type') ?? '';
  try {
    if (contentType.includes('application/json')) {
      const body = (await request.json()) as Record<string, unknown>;
      socketId = body.socket_id;
      channelName = body.channel_name;
    } else {
      const form = await request.formData();
      socketId = form.get('socket_id');
      channelName = form.get('channel_name');
    }
  } catch {
    return Response.json({ error: 'invalid_request' }, { status: 400 });
  }

  if (
    typeof socketId !== 'string' ||
    typeof channelName !== 'string' ||
    !SPIKE_CHANNEL.test(channelName)
  ) {
    return Response.json({ error: 'invalid_channel' }, { status: 400 });
  }

  const parsed = parsePusherConfig(process.env);
  if (!parsed.ok) {
    // Chỉ báo thiếu cấu hình, không nêu tên biến hay giá trị ra ngoài.
    return Response.json({ error: 'realtime_unconfigured' }, { status: 503 });
  }

  try {
    return Response.json(signChannel(parsed.config, socketId, channelName));
  } catch {
    return Response.json({ error: 'invalid_channel' }, { status: 400 });
  }
}
