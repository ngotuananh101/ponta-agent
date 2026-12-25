# Quy ước triển khai Ponta Agent

Đọc [bàn giao](docs/HANDOFF.md), [quyết định](docs/DECISIONS.md), [roadmap](docs/ROADMAP.md) và [backlog](docs/BACKLOG.md). Xem [kiến trúc](docs/architecture/overview.md) và ADR liên quan trước khi sửa giao thức hoặc phạm vi tin cậy.

- Mỗi bản cài có một chủ, nhiều thiết bị. Không có dịch vụ mặc định của tác giả. Không lấy code hoặc tài nguyên DSH.
- Trước khi làm, đối chiếu trạng thái repo và các phụ thuộc. Ưu tiên thay đổi nhỏ kèm ca kiểm thử. Giữ thay đổi hiện có của người khác.
- Chỉ chốt PA-014 sau khi [PA-068](docs/spikes/PA-068.md) PASS — SPIKE SCOPE ONLY với bằng chứng và đã tick (D18). Windows keyring thật/LOCKED production thuộc PA-074, Web/mobile production thuộc PA-075, E2E LOCKED thuộc PA-049, rà soát độc lập PA-058 — không coi PASS spike là production đã chạy hay bảo đảm E2EE. Khi thiếu tài khoản thử thì ghi BLOCKED và tiếp tục việc độc lập.
- Không commit secret, QR thật, dữ liệu cá nhân hoặc transcript riêng. Dùng cấu hình thử do chủ cấp. Không tự publish hay deploy lên hạ tầng thật.
- Khi hoàn tất, cập nhật checkbox trong BACKLOG.md và chạy `node scripts/export-backlog.mjs` rồi `node scripts/export-backlog.mjs --check`. Không sửa CSV thủ công. Ghi lệnh, kết quả, bằng chứng đã lọc vào báo cáo mốc. Giữ HANDOFF.md ngắn.
- Dùng cùng một bộ kiểm thử Web cho Vercel và Docker. Báo riêng kết quả mỗi môi trường. Không coi build cục bộ là bằng chứng triển khai thành công.
