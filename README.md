# Ponta Agent

Bản 2.2 · Khung dự án và tài liệu để triển khai. Chưa có sản phẩm có thể khởi động.

Ponta Agent hướng tới một chủ tự vận hành Web và điều khiển nhiều máy đã ghép. Agent thực thi tại máy. Không có dịch vụ trung tâm của tác giả.

## Bắt đầu

- [Bàn giao ngắn](docs/HANDOFF.md) và [hướng dẫn cho agent](AGENTS.md)
- [Roadmap](docs/ROADMAP.md), [backlog gốc](docs/BACKLOG.md) và [bản CSV](docs/BACKLOG.csv)
- [Nhật ký quyết định](docs/DECISIONS.md), [kiến trúc](docs/architecture/overview.md) và [công nghệ](docs/architecture/technology.md)
- [Triển khai hai môi trường](docs/architecture/deployment.md) và [kiểm chứng PA-068](docs/spikes/PA-068.md)

## Cập nhật công việc

Dùng Node.js để chạy các lệnh sau từ thư mục gốc. Không cần tải package để xuất CSV.

```sh
node scripts/export-backlog.mjs
node scripts/export-backlog.mjs --check
```

Dùng đúng mẫu task hai dòng trong Markdown. Checkbox chỉ chuyển sang hoàn tất khi có bằng chứng. Xem báo cáo trong docs/reports để biết chi tiết. PA-001 chịu trách nhiệm thêm dependency có version, lockfile, cấu hình build, CI và ứng dụng mẫu. Không chạy deploy từ bộ khung này.

## Giấy phép

[MIT](LICENSE) · [Ghi chú phát hành](docs/architecture/licensing.md).
