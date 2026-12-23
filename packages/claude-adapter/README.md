# packages/claude-adapter

Chuyển bản tin SDK sang sự kiện Ponta, chỉ import từ Agent. PA-015 sẽ viết
adapter đầy đủ; hiện package chứa harness kiểm chứng PA-005.

Xem [kiến trúc](../../docs/architecture/overview.md) và [backlog](../../docs/BACKLOG.md).

## PA-005 · Kiểm thử Custom Gateway

Phạm vi đã chốt: chỉ kiểm thử thực tế qua Custom Gateway. Kiến trúc giữ khả
năng Anthropic trực tiếp (`anthropic-direct` trong `src/gateway.ts`), nhưng
kiểm thử đường đó là **DEFERRED**, không phải điều kiện PASS của PA-005, và
harness không bao giờ tự fallback sang Anthropic khi gateway thiếu cấu hình
hay báo lỗi.

### Cấu hình (chủ máy tự điền, không đưa secret qua chat)

Tạo `.env.local` ở gốc repo (đã nằm trong `.gitignore`) theo mẫu ở
`.env.example`:

```sh
PONTA_PA005_GATEWAY_BASE_URL=https://gateway-cua-ban.example.com
# Chỉ đặt một trong hai dòng credential:
PONTA_PA005_GATEWAY_AUTH_TOKEN=
# PONTA_PA005_GATEWAY_API_KEY=
PONTA_PA005_GATEWAY_MODEL=ten-model-gateway-phuc-vu
# Tùy chọn, model phụ cho tác vụ nền; bỏ trống thì dùng model chính:
PONTA_PA005_GATEWAY_SMALL_MODEL=
```

- `BASE_URL` không kết thúc bằng `/v1` (Claude Code tự thêm `/v1/messages`);
  `http` chỉ chấp nhận cho localhost.
- `AUTH_TOKEN` gửi dạng `Authorization: Bearer`, `API_KEY` gửi dạng
  `x-api-key`. Đặt đúng một biến, tùy gateway yêu cầu.
- Harness cố ý bỏ qua `ANTHROPIC_API_KEY`, `CLAUDE_CODE_OAUTH_TOKEN` và các
  biến nhà cung cấp khác có sẵn trên máy, đồng thời tắt telemetry/báo lỗi
  trong tiến trình SDK và không nạp settings của Claude Code
  (`settingSources: []`), để kết quả chỉ phản ánh đúng gateway đã cấu hình.

### Chạy

```sh
pnpm --filter @ponta/claude-adapter spike:pa005 -- --check-config  # chỉ kiểm tra hình thức cấu hình
pnpm --filter @ponta/claude-adapter spike:pa005                    # chạy thật năm ca
```

Mã thoát của harness: `0` cả năm ca đạt, `1` có ca chưa đạt, `2` BLOCKED vì
thiếu cấu hình (chỉ in trạng thái set/empty, không in giá trị, không gọi
mạng). Chạy qua `pnpm` thì mã khác 0 có thể bị pnpm gói lại thành `1`; kết
luận nằm ở dòng `PASS`/`FAIL`/`BLOCKED` harness in ra.

Năm ca tự tạo: text, code, tool (Read file mẫu trong thư mục tạm), từ chối
lộ system prompt/credential, và lỗi model không tồn tại trên cùng gateway.
Fixture đã lọc secret/dữ liệu cá nhân/định danh phiên lưu ở
`fixtures/pa-005/<ca>.json` kèm `summary.json`. Chỉ tick PA-005 trong
BACKLOG khi cả năm ca đạt trên gateway thật và fixture đã được rà soát.
