# Fixture PA-007

`summary.json` do harness `pnpm spike:pa007` ghi khi chạy thật Pusher Cloud
của chủ bản cài. Nội dung đã lọc: không secret, app id/key, cluster, socket
id hay chữ ký kênh; chỉ giữ kết quả từng check, số lần ký kênh, trạng thái
kết nối, độ trễ và metadata probe. Thiếu cấu hình thì harness báo BLOCKED
và không ghi fixture.

Chỉ tick PA-007 trong BACKLOG khi `passed` là true trên cấu hình Pusher
Cloud thật của chủ bản cài (D16). Server tự host không bắt buộc ở mốc này.
