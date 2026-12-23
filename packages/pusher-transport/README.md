# packages/pusher-transport

Một adapter pusher-js cho Cloud và Custom, điều tiết tốc độ, trạng thái kết
nối và định tuyến.

Xem [kiến trúc](../../docs/architecture/overview.md) và [backlog](../../docs/BACKLOG.md).

Hiện package chứa nền cấu hình/ký kênh dùng chung và harness kiểm chứng
PA-007. PA-016 sẽ viết PusherTransport đầy đủ (đăng ký kênh, reconnect,
dispose, điều tiết) trên nền này sau khi PA-007 có bằng chứng và PA-014 chốt
giao thức.

- `src/config.ts` — cấu hình Pusher Cloud từ 4 biến chuẩn, kiểm tra hình
  thức cấu hình Custom (tự host) cho kiến trúc, cấu hình công khai cho
  client.
- `src/client.ts` — factory pusher-js dùng chung Web và Node.
- `src/server.ts` — ký kênh/phát sự kiện bằng thư viện `pusher`, chỉ backend
  (entry `@ponta/pusher-transport/server`).
- `src/probe.ts`, `src/sanitize.ts` — metadata probe và lọc bằng chứng.
- `src/run-pa007.ts` — harness chạy thật Pusher Cloud.

## PA-007 · Kiểm tra endpoint theo giao thức Pusher

Phạm vi đã chốt (D16): **chỉ Pusher Cloud thật** của chủ bản cài, Cloud PASS
là đủ tick PA-007. Server tự host tương thích Pusher **không bắt buộc** ở
mốc này; kiến trúc vẫn giữ dạng cấu hình Custom dùng chung client/ký kênh
cho PA-016/PA-033, nhưng chưa chạy thật thì không suy ra server tự host nào
đã tương thích. Web và Node dùng cùng cấu hình Pusher của chủ bản cài;
kiểm tra ký kênh private, sự kiện hai chiều, metadata, ngắt và kết nối lại.
Không tự chuyển đích khi thiếu cấu hình hay lỗi.

### Cấu hình (chủ máy tự điền, không đưa secret qua chat)

Điền đúng 4 biến chuẩn vào `.env.local` ở gốc repo (đã nằm trong
`.gitignore`) theo mẫu ở `.env.example`:

```sh
PUSHER_APP_ID=
PUSHER_KEY=
PUSHER_SECRET=
PUSHER_CLUSTER=
```

- Bật **Client Events** cho app trong Pusher Cloud, nếu không sự kiện
  `client-pa007-probe` sẽ bị từ chối.
- `NEXT_PUBLIC_PUSHER_KEY`/`NEXT_PUBLIC_PUSHER_CLUSTER` được chấp nhận thay
  cho `PUSHER_KEY`/`PUSHER_CLUSTER` nếu đã dùng tên đó cho trình duyệt;
  không cần điền cả hai tên.
- Secret chỉ ở backend: Next.js ký kênh qua `POST /api/realtime/auth`
  (thư viện `pusher`), client chỉ nhận app key + cluster và không chọn
  đích. Route ký kênh là cổng spike: chỉ chạy khi harness tự đặt
  `REALTIME_SPIKE_ENABLED=1` cho tiến trình Next.js cục bộ của nó, chỉ ký
  kênh `private-pa007-*`. Không bật cổng này trên bản đã triển khai. Phân
  quyền thật thuộc PA-030.

### Chạy

```sh
pnpm spike:pa007 -- --check-config   # chỉ kiểm tra hình thức, không gọi mạng
pnpm spike:pa007                     # chạy thật Pusher Cloud
```

Harness tự khởi động Next.js cục bộ (bản build nếu có, không thì dev) để vai
Web xin chữ ký qua Route Handler thật; vai Node ký trong tiến trình bằng
cùng mã server. Kiểm tra: kết nối Web+Node, ký và đăng ký kênh private, sự
kiện client Web→Node và Node→Web, sự kiện server tới cả hai, chữ ký sai bị
từ chối, ngắt/kết nối lại Node kèm ký kênh lại, trao đổi tiếp sau reconnect.
Mọi sự kiện mang metadata `probeId/seq/from/to/kind/sentAt/nonce` và được
đối chiếu ở đầu nhận.

Mã thoát: `0` PASS, `1` FAIL, `2` BLOCKED vì thiếu cấu hình (chỉ in
set/empty của 4 biến, không gọi mạng). Chạy qua `pnpm` thì mã khác 0 có thể
bị pnpm gói lại thành `1`; kết luận nằm ở dòng PASS/FAIL/BLOCKED harness in
ra. Bằng chứng đã lọc (không secret, app id/key, cluster, socket id, chữ
ký) lưu ở `fixtures/pa-007/summary.json` khi chạy thật. Chỉ tick PA-007
trong BACKLOG khi Pusher Cloud PASS trên cấu hình thật của chủ bản cài.

Giới hạn: vai Web trong harness là pusher-js chạy trong Node dùng đúng
factory của Web (`apps/web/lib/realtime.ts`) và Route Handler Next.js thật,
chưa phải trình duyệt thật; kiểm chứng trình duyệt thuộc PA-008/PA-016.
