# apps/agent

CLI Node.js, danh tính cục bộ, SQLite, quản lý quyền và Claude Agent SDK. Không mở dịch vụ mạng công khai.

Xem [kiến trúc](../../docs/architecture/overview.md) và [backlog](../../docs/BACKLOG.md).

## Prototype PA-068: Agent vault + CLI

Vault cục bộ giữ danh tính Ed25519, gateway keys và token dài hạn trong một
envelope mã hóa dùng chung cho ba mode mở khóa. Đây là prototype spike để
kiểm chứng vòng đời khóa, chưa phải toàn bộ Agent production. Chỉ phụ
thuộc `@ponta/secure-transport` cho fingerprint danh tính hiển thị ở CLI
(`fingerprintForPublicKey`), không dùng API transport của package đó.

### Kiến trúc envelope

- DEK 256-bit sinh bằng CSPRNG (`randombytes_buf` của libsodium sumo) mã hóa
  payload secret bằng XChaCha20-Poly1305 (AEAD), AAD gắn
  `format/version/vaultId/createdAt`.
- KEK theo mode wrap DEK bằng cùng AEAD; AAD của lớp wrap gắn thêm
  `createdAt`, `generation`, `mode`, metadata KDF và tham chiếu keyring,
  nên sửa metadata là mở khóa thất bại.
- Envelope JSON **version 2** (prototype, không tương thích ngược v1 — vault
  v1 phải setup lại) ghi `mode`, `generation` tăng mỗi lần ghi, params KDF
  (nếu passphrase) và tham chiếu keyring (nếu keyring); không chứa plaintext
  secret nào. File vault quyền `0600`. Envelope được validate chặt hình
  dạng: đúng tập field, metadata khớp mode, keyring service/account pin
  cứng `ponta-agent-vault` / `vault-<vaultId>`, salt đúng 16 byte, nonce/
  ciphertext đúng độ dài và base64 chuẩn; sai bất kỳ điểm nào là
  `vault-corrupt`, không truy vấn keyring theo tham chiếu bị sửa.
- Ghi atomic: file tạm cùng thư mục (`0600`) → `fsync` → `rename` → `fsync`
  thư mục, dưới lockfile liên tiến trình `<vault>.lock` (O_EXCL; xem dưới).
  Backup `<vault>.bak` chỉ là envelope ngay trước của **chính lần ghi đó**,
  bọc kèm `generation` đích và SHA-256 của raw envelope (vẫn chỉ là
  ciphertext). Chỉ rollback khi rename của lần ghi đó đã thật sự xảy ra;
  lỗi trước rename (kể cả ghi backup lỗi) không đụng file chính và không
  dùng backup cũ. Verify envelope mới từ đĩa thành công thì xóa backup
  (xóa không được chỉ là cảnh báo; backup còn lại không tự dùng được).
  Rollback thất bại thì giữ cả file chính mới lẫn backup, không unlink
  vault, không dọn credential mới, và báo `rollback-failed`.
- **Không tự khôi phục**: file chính mất, hỏng (JSON cắt cụt/sai hình dạng)
  hoặc không đọc được đều báo lỗi rõ (`vault-missing`/`vault-corrupt`/
  `vault-unreadable`) và giữ nguyên cả hai file. Khôi phục backup chỉ qua
  API/CLI explicit có xác nhận (`vault restore-backup`, gõ đúng `RESTORE`),
  chỉ khi file chính mất/hỏng — file chính còn hợp lệ thì từ chối để không
  hồi sinh credential/mode cũ — và backup phải khớp hash/generation.
  `setup`/`create` cũng từ chối tạo identity mới khi file chính mất nhưng
  backup còn tồn tại.
- Buffer secret (`Uint8Array`) được `memzero` sau khi dùng trong giới hạn JS;
  string bất biến của JS không xóa được nên code tránh tạo/giữ string từ
  secret ngoài payload JSON bắt buộc lúc tạo/mở vault.

### Ba mode mở khóa

| Mode          | KEK                                                                                                               | Ghi chú                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| ------------- | ----------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `keyring`     | 256-bit ngẫu nhiên lưu trong keyring hệ điều hành qua `@napi-rs/keyring` `Entry`                                  | Linux pin `{ linux: { store: 'secret-service' } }`, tuyệt đối không fallback kernel keyutils. Lỗi được phân loại `unavailable/locked/denied/generic` (message gốc bị lọc); entry mất là lỗi rõ. Không tự chuyển mode, không tự sinh KEK thay thế.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| `passphrase`  | Argon2id (`crypto_pwhash` sumo), salt riêng 16 byte/vault                                                         | Mặc định `ops=2`, `mem=64 MiB`, params ghi trong envelope. Thiếu RAM thì lỗi rõ, không tự giảm params. Passphrase tối thiểu 12 byte khi tạo/đổi (unlock vault cũ không bị chặn bởi chính sách này). Nhập ẩn tại terminal (Ctrl-C/Ctrl-D hủy rõ ràng), confirm khi tạo/đổi, không lưu password, không nhận qua argv/Web/API/Pusher/DB. Sai password không đổi file. Restart luôn LOCKED.                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| `secret-file` | Khóa đúng 256-bit trong file do chủ máy cấp (raw 32 byte, base64 hoặc hex của 32 byte; chuỗi yếu/tùy ý bị reject) | `PONTA_VAULT_MODE=secret-file`, `PONTA_VAULT_SECRET_FILE=<path>` (env chỉ chứa path), hoặc `$CREDENTIALS_DIRECTORY/ponta_vault_key` của systemd; Docker trỏ thẳng `/run/secrets/...`. Luôn `realpath` trước rồi mới xét vùng Docker/systemd (`/run/secrets`, `/run/credentials`, `$CREDENTIALS_DIRECTORY` — cả vùng cũng xét sau realpath) theo đích thật; mở đích bằng `O_NOFOLLOW` + `fstat` trên fd rồi đọc từ fd (không TOCTOU stat/read, chặn kích thước 4 KiB). Kiểm tra file thường, owner (uid tiến trình hoặc root), quyền `0600` ngoài vùng secret Docker/systemd — symlink tới file đạt các kiểm tra đó thì được phép, symlink không vòng qua được kiểm tra quyền của đích. Thiếu/sai/không đọc được là LOCKED, không tự sinh khóa thay thế cho vault đã tồn tại. Giới hạn: ai đọc được file trên cùng máy (hoặc root) thì mở được vault. |

Migration đủ 6 hướng giữa ba mode và `change-password` đều xác thực
credential hiện tại (CLI xác thực xong mới hỏi credential mới), giữ nguyên
DEK/identity/payload ciphertext, verify mode mới từ đĩa rồi mới dọn
credential cũ (xóa KEK keyring cũ theo account pin cứng); thất bại trước
rename không đụng file chính, thất bại sau rename rollback về đúng backup
của lần ghi đó. Mọi thao tác ghi (`create`/`migrate`/`change-password`/
restore) chạy dưới lockfile `<vault>.lock` tạo bằng O_EXCL chứa pid/token:
lock của pid đang sống không bao giờ bị cướp (`vault-busy`, không chờ vô
hạn); lock stale (pid đã chết và cũ hơn 10 phút) được thu hồi bằng rename
nguyên tử + kiểm tra nội dung. Giới hạn: pid bị tái sử dụng bởi tiến trình
khác sẽ làm lock trông như đang sống — chủ máy kiểm tra rồi xóa lockfile
thủ công. Unlock thất bại khóa session cũ; thao tác ghi cũng khóa session
cũ trước khi chạy, nên sau migrate/change-password phải mở khóa lại bằng
credential mới.

### Locked gate và recovery

Khi LOCKED, Agent không execute command, không gọi gateway, không giải mã
dữ liệu nghiệp vụ, không tạo identity mới, không mở khóa từ xa và không có
plaintext fallback; `status` chỉ cho biết vault tồn tại, mode, version,
trạng thái LOCKED, file chính có corrupt hay không và có backup bên cạnh
hay không (không tự khôi phục).

Không có backdoor, master key, cloud recovery hay reset password. Mất mọi
phương thức mở khóa thì chỉ còn reset explicit (gõ đúng `RESET`); prototype
chỉ kiểm tra confirm và giữ nguyên vault cũ, không tự xóa — chủ máy tự lưu
trữ/xóa file rồi setup và ghép lại thiết bị.

### CLI

```text
ponta-agent setup [--mode keyring|passphrase|secret-file] [--non-interactive] [--vault <path>]
ponta-agent vault status|unlock|lock|change-password|migrate --to <mode>|restore-backup [--vault <path>]
```

- Đường dẫn vault: `--vault`, `PONTA_VAULT_PATH`, mặc định
  `$XDG_DATA_HOME/ponta-agent/vault.json` (thường là
  `~/.local/share/ponta-agent/vault.json`); Windows mặc định
  `%APPDATA%\ponta-agent\vault.json`.
- `setup` tự phát hiện keyring bằng probe ghi-đọc-xóa một entry ngẫu nhiên
  (account + giá trị ngẫu nhiên, không phải secret của vault, luôn cleanup;
  cleanup thất bại coi như không khả dụng) và ưu tiên keyring; không có
  keyring thì đề xuất passphrase và cho chọn secret-file. Nếu keyring được
  tự chọn nhờ probe nhưng tạo vault vẫn fail vì keyring, CLI đề xuất lại
  passphrase/secret-file và chỉ chuyển khi người dùng xác nhận rõ — không
  tự chuyển mode âm thầm; mode chỉ định tường minh thì fail thẳng.
  Non-interactive secret-file đi qua env path, secret không qua argv
  (`--password/--secret/...` bị reject). Lỗi CLI không echo lại argv/answer
  người dùng nhập (có thể là secret dán nhầm).
- Fingerprint hiển thị khi setup/unlock là fingerprint thật của
  `@ponta/secure-transport` (`fingerprintForPublicKey`, BLAKE2b-256 nhóm 4
  hex), dùng để so sánh ngoài băng khi ghép thiết bị.
- Giới hạn prototype: `vault unlock` chỉ mở khóa trong process-local của
  lệnh CLI đó và khóa lại ngay khi lệnh kết thúc. Chưa có daemon IPC
  production (PA-074 theo D18) nên không giữ trạng thái unlocked xuyên
  process, và CLI không giả vờ làm được điều đó. Production NOT RUN.

### Windows

- Keyring dùng Windows Credential Manager qua `@napi-rs/keyring` (tùy chọn
  pin `secret-service` chỉ áp dụng Linux); macOS dùng Keychain.
- Mode bits `0600` và uid không có ý nghĩa trên Windows: vault/secret-file
  không được bảo vệ bằng ACL bởi code này, secret-file bỏ qua kiểm tra
  owner/quyền và `O_NOFOLLOW` không tồn tại — chỉ còn realpath + file
  thường + chặn kích thước. Chủ máy phải tự siết ACL của thư mục vault và
  secret-file. `fsync` thư mục là best-effort. Lockfile vẫn hoạt động qua
  O_EXCL + kiểm tra pid sống.
- Chưa có bằng chứng chạy thật trên Windows trong prototype này; các điểm
  trên là hành vi theo thiết kế/code, cần verify trên máy Windows thật.
  Theo D18 đây là Acceptance transferred sang PA-074 (Windows Credential
  Manager thật, vault/CLI đa nền tảng, daemon/IPC, LOCKED enforcement),
  không DEFERRED khỏi MVP: Platform NOT VERIFIED cho tới khi PA-074 chạy
  thật; PASS spike PA-068 không thay bằng chứng Windows.

### Giới hạn khác

- SQLite/history của Agent **không** mặc định được mã hóa bởi vault này;
  vault chỉ bảo vệ payload secret nêu trên. Bảo vệ dữ liệu cục bộ còn lại là
  việc của các mốc sau.
- Test dùng fake keyring adapter/entry factory, không ghi keyring thật;
  probe ghi-đọc-xóa + cleanup được test qua entry giả, probe trên keyring
  thật của từng hệ điều hành vẫn cần verify thủ công ngoài test tự động.
- Test dùng params Argon2id thấp chỉ qua injection rõ ràng
  (`allowWeakKdfForTests`); mặc định production `ops=2`, `mem=64 MiB` có test
  assert riêng. Benchmark params mặc định chạy riêng ngoài suite:

```bash
pnpm --filter @ponta/agent build
node apps/agent/dist/bench-kdf.js 3
```
