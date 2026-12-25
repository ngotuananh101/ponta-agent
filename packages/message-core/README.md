# packages/message-core

Message Core tự viết (PA-009): TypeScript thuần, deterministic reducer
dùng chung Web + Agent. Không phụ thuộc React/Next/DOM/Node/SDK/SQLite/
Pusher/WebSocket, không I/O hay side effect, không thực thi tool và
không quyết định cấp quyền — chỉ giữ trạng thái transcript và duyệt.
Chưa tích hợp production Web/Agent: PA-013 dùng cho Web mock, PA-015
viết adapter dịch message SDK thành event của core. Đây không phải
giao thức v1 (PA-014 chưa chốt) và không phải contract thô của SDK.

Xem [kiến trúc](../../docs/architecture/overview.md),
[ADR 001](../../docs/adr/001-message-core.md) (Proposed tới PA-013) và
[backlog](../../docs/BACKLOG.md).

## API

Một state cho đúng một session, không global registry/singleton:

```ts
import {
  applyMessageEvent,
  createInitialState,
  reduce,
  replay,
} from '@ponta/message-core';

let state = createInitialState(sessionId);
state = reduce(state, event);
const result = applyMessageEvent(state, event); // status + diagnostic
state = replay(state, events);
```

- Idempotent theo `(sessionId, seq)`; không dedupe theo nội dung hay ID
  đơn lẻ. Cùng `(sessionId, seq)` khác nội dung là `conflict`, không ghi
  đè. Event khác session trả diagnostic `session_mismatch`.
- `seq` theo session là thứ tự chuẩn: message xếp theo `firstSeq`,
  block theo `blockIndex`, update tại chỗ không đổi vị trí; `timestamp`
  chỉ để hiển thị.
- Gap buffer mặc định tối đa 256 event, 1MiB, khoảng trống seq tối đa
  1024 (override qua `createInitialState(sessionId, options)`); vượt
  giới hạn trả diagnostic `resync_required` và không mutate/advance.
  Duplicate được kiểm tra trước khi tính quota. Lấp khoảng trống thì
  drain buffer theo seq; `lastContiguousSeq`/`needsResync` cho biết
  điểm liên tục và nhu cầu resync/snapshot.
- Block có cấu trúc và identity ổn định: `text`/`code`/`refusal`/
  `error`, `tool_use`, `tool_result`, `unknown` (giữ nguyên, không
  render). Tool JSON fragment chỉ parse khi complete
  (`tool.input-completed`, `tool.completed` hoặc final). Final
  reconcile thay bản streaming nhưng không xóa `tool_result`,
  `tool_use` đã terminal hay `unknown`.
- Tool result đến trước start được giữ placeholder theo `toolUseId`
  trong session (kèm `parentToolUseId`); start muộn merge metadata,
  không ghi đè result và không hồi sinh trạng thái đang chạy. Terminal
  conflict khác output/isError báo `conflict`, không ghi đè.
- Approval chỉ là state `pending -> approved|rejected|expired|cancelled`:
  không intent/effect/callback, không optimistic, không tự hết hạn
  theo đồng hồ, độc lập với tool execution và message lifecycle.
- Message lifecycle `streaming -> completed|failed|cancelled`, giữ
  partial khi lỗi/hủy, error text được sanitize không lộ secret/raw,
  disconnect không tự làm failed, terminal không hồi sinh (conflict
  báo lỗi), retry là message mới ngoài core.
- Event vào core được validate lúc chạy: event invalid (kể cả unknown
  event type) không mutate state, không advance seq, không vào buffer,
  không throw; `applyMessageEvent` trả diagnostic có cấu trúc tách
  khỏi state chính. Unknown block khác unknown event type: block được
  giữ nguyên.
- Immutable với structural sharing, type `readonly`, không Immer hay
  deep clone toàn bộ: nhánh không đổi giữ reference, no-op/duplicate/
  replay/invalid giữ nguyên reference state.
- Snapshot in-memory: `snapshotState`/`serializeState`/`restoreState`
  tiếp tục từ state JSON serialize được, bảo toàn session/seq/message/
  tool/approval; buffer chưa áp dụng không tính vào snapshot. Không
  persistence/wire/migration/network.
- Replay không kích hoạt hành động: reducer không phát effect nào.

## Kiểm thử và benchmark

```sh
pnpm --filter @ponta/message-core test
pnpm --filter @ponta/message-core bench
```

Benchmark synthetic 1k/5k/10k event (streaming delta, tool song song,
duplicate/gap) chỉ ghi nhận số liệu, không phải tiêu chí nghiệm thu và
không chạy trong CI/test. Kết quả ghi ở `docs/reports/M1.md`.
