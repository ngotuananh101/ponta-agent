# packages/secure-transport

Prototype PA-068: xác thực hai chiều và mã hóa frame giữa Web và Agent qua
relay không tin cậy. **Đây là prototype spike để kiểm chứng, không phải
production và không phải tuyên bố E2EE an toàn tuyệt đối.** Chưa có rà soát
độc lập (PA-058) — Security assurance NOT CLAIMED. Trạng thái kiểm chứng
cập nhật 25/12/2026 theo D18: harness trên Pusher Cloud thật đã chạy
**10/10** (`fixtures/pa-068/summary.json`, handshake 145ms, data một chiều
48ms, reconnect handshake 146ms; vai Web là pusher-js trong Node + Route
Handler Next.js thật, chưa phải trình duyệt thật trên relay); khóa Web đã
chạy trên Chrome 157 + Firefox 162 desktop thật và mobile emulated trong
Docker 3/3 (IndexedDB + wrapped key `extractable=false`, reload giữ nguyên
fingerprint, xóa DB pairing lại); matrix spike 24/24 PASS gồm hidden TTY
thật và Linux keyring locked/denied thật. PA-068 là **Prototype PASS —
SPIKE SCOPE ONLY, đã tick ngày 25/12/2026 theo D18**. Production NOT RUN: Windows/macOS
production Platform NOT VERIFIED (PA-074), Web/mobile thật production
PA-075, E2E LOCKED PA-049. Xem thêm
[ADR 002](../../docs/adr/002-untrusted-cloud.md) và
[kiến trúc](../../docs/architecture/overview.md).

## Lựa chọn thư viện

- Chỉ dùng `libsodium-wrappers` bản **standard** (0.9.0). Không Noble, không
  thuật toán/provider dự phòng, không thương lượng suite: peer khai version
  hoặc suite khác bị từ chối thẳng.
- Suite duy nhất:
  `ponta-secure-v1:ed25519+x25519+blake2b256+hkdf-sha256+xchacha20-poly1305`.
- Lưu ý thực tế đã kiểm chứng: bản standard **không có**
  `crypto_hash_sha256` (chỉ bản sumo mới có), nên hash transcript/fingerprint
  dùng BLAKE2b-256 qua `crypto_generichash`. HKDF-SHA256
  (`crypto_kdf_hkdf_sha256_extract/expand`) có trong bản standard và được
  dùng đúng như thiết kế.
- Type cho libsodium được tự định nghĩa tối thiểu trong `src/sodium.ts`
  (bề mặt thật sự dùng), không thêm `@types/*` lệch version.
- Dependency `@ponta/pusher-transport` chỉ dùng cho harness PA-068
  (`src/run-pa068.ts`, `pnpm spike:pa068`): lõi frame/handshake là object
  JSON thuần để tầng relay tự vận chuyển. Detail lỗi ghi vào fixture
  harness chỉ là mã/nhãn cố định đã lọc (`src/pa068-harness.ts`): không
  ghi channel, socket id, auth, secret hay output thô của Next.js.

## Kiến trúc

### Danh tính và ghép máy (pairing)

- Mỗi đầu có một danh tính Ed25519 dài hạn (`createIdentity`).
- Fingerprint là BLAKE2b-256 domain-separated của public key, hex nhóm 4 ký
  tự, để người dùng so khớp ngoài luồng.
- Payload ghép máy (`encodePairingPayload`) là một chuỗi
  `ponta-pair:v1:<base64url>` gọn cho QR, chỉ chứa version, suite, role,
  context/kênh và identity public key — không chứa secret. Fingerprint cố ý
  **không** nằm trong QR: nó được suy ra từ khóa, và người dùng xác nhận
  fingerprint suy ra đó với thiết bị kia ngoài luồng (fingerprint trong QR
  chỉ luôn khớp với khóa của chính QR đó).
- `PinnedPeer` ghim danh tính peer ở mỗi đầu **kèm context ghép máy**
  (`PinnedPeerRecord.context`): ghim lần đầu bắt buộc fingerprint người
  dùng đã xác nhận khớp; khóa thay thế luôn bị từ chối, không bao giờ tự
  ghim; cùng khóa nhưng khác context cũng bị từ chối; reset/re-pair chỉ
  khi xác nhận explicit (`reset(true)`,
  `rePair(..., { explicitResetConfirmed: true })`). Handshake đối chiếu
  context với context của pin ngay khi khởi tạo. Record pin cũ thiếu
  context bị từ chối rõ ràng và phải re-pair explicit (vault Web chỉ cho
  nâng cấp khi re-pair đúng khóa đã ghim, không cho khóa khác chen vào).
- Lưu trữ pin là việc của caller (`toJSON`/`fromJSON`); phía Web dùng vault
  ở `web-key` (bên dưới). Phía Agent chưa có kho khóa trong prototype này.

### Handshake xác thực hai chiều

Ba thông điệp JSON: `hello` (initiator, thường là Web) → `response`
(responder, thường là Agent) → `finish` (initiator).

- Mỗi phiên sinh cặp khóa X25519 ephemeral mới (`crypto_kx_keypair`) và
  nonce 32 byte mỗi đầu; initiator sinh `sessionId` 16 byte.
- Transcript gồm version, suite, context/kênh, sessionId, role hai đầu,
  identity public key hai đầu, ephemeral public key hai đầu và nonce hai
  đầu, mã hóa length-prefixed domain-separated. Cả hai đầu ký Ed25519 trên
  toàn bộ transcript (kèm role người ký). Sai role, sai context, downgrade
  version/suite, thay identity (không khớp pin) hoặc sửa bất kỳ trường nào
  đều bị từ chối; kiểm tra pin diễn ra trước key agreement.
- Khóa phiên: X25519 (`crypto_scalarmult`, từ chối shared secret toàn 0)
  → HKDF-SHA256 với salt là hash transcript, info domain-separated riêng
  cho từng chiều (`data/web->agent`, `data/agent->web`) và cho key
  confirmation từng role. Khóa gửi/nhận tách theo role.
- Key confirmation bắt buộc trước dữ liệu: initiator chỉ tạo session sau
  khi kiểm chứng chữ ký + confirmation của responder; responder chỉ có
  `PendingHandshake` không có bề mặt encrypt/decrypt cho tới khi
  `complete(finish)` kiểm chứng chữ ký + confirmation của initiator.
  Confirmation là đầu ra HKDF domain-separated riêng, so sánh constant-time
  (`memcmp`).
- Ephemeral private key, shared secret và PRK bị `memzero` ngay sau derive;
  confirmation key bị zero sau handshake; `session.close()` zero khóa
  phiên. Handshake dùng một lần: thất bại là đốt ephemeral (responder đốt
  ngay cả khi hello không hợp lệ), không thử lại trên cùng đối tượng.
- Handshake có hạn dùng: `HandshakeOptions.timeoutMs` (mặc định
  `DEFAULT_HANDSHAKE_TIMEOUT_MS` = 120s), `expiresAt`/`expired` trên
  initiator/responder/pending và `close()` trên initiator/pending; hết
  hạn thì tự đóng, zero khóa và ném `handshake-expired`.

### Frame

- XChaCha20-Poly1305 (`crypto_aead_xchacha20poly1305_ietf_*`), plaintext
  tối đa 1 MiB mỗi frame trong prototype (chunking thuộc tầng trên).
- AAD gồm version, suite, sessionId, direction, seq và transcript hash.
- Nonce deterministic 24 byte: byte role của người gửi + seq 64-bit, không
  truyền trên dây. Lý do chọn counter thay vì random: khóa đã tách theo
  chiều và mới mỗi phiên, seq tăng đơn điệu và không bao giờ lặp trong một
  phiên, nên nonce không bao giờ tái dùng dưới cùng một khóa; đồng thời
  tiết kiệm 24 byte/frame và tránh phụ thuộc chất lượng RNG cho mỗi frame.
- Seq nhận phải tăng nghiêm ngặt: replay/duplicate/cũ bị từ chối; cho phép
  nhảy cóc (frame mất trên relay) nhưng frame đến muộn sau đó bị coi là cũ.
  Frame bị sửa, sai nguồn, sai session, sai direction bị từ chối và
  **không** advance trạng thái nhận, nên frame thật cùng seq vẫn được nhận
  sau đó.
- `measureFrameOverhead(frame, plaintextBytes)` đo byte plaintext,
  ciphertext (plaintext + 16 byte tag), base64 và JSON frame trên dây.

### Forward secrecy (mức prototype)

Reconnect tạo ephemeral và khóa phiên mới; frame phiên cũ bị từ chối ở
phiên mới kể cả khi sửa sessionId; chỉ có identity private key (không có
ephemeral/session key) không mở được frame đã bắt. Đây là kiểm chứng hành
vi ở mức prototype trong test, **không** phải chứng minh hình thức và không
tuyên bố an toàn tuyệt đối: nếu ephemeral/session key còn trong bộ nhớ bị
lộ, hoặc đầu cuối bị chiếm, frame vẫn lộ.

### Khóa Web (`@ponta/secure-transport/web-key`)

- Identity private key của Web chỉ lưu dạng wrapped: mã hóa AES-256-GCM
  bằng khóa WebCrypto sinh với `extractable: false`, lưu trong IndexedDB
  (`IndexedDbWrappedKeyStore`, structured clone giữ CryptoKey không
  extractable). AAD ràng buộc blob với record id, public key, fingerprint.
  Không lưu private key thô ở localStorage/sessionStorage/cookie.
  (Dùng encrypt/decrypt thay vì `wrapKey` vì identity key là byte của
  libsodium, không phải CryptoKey.)
- `WebIdentityVault` quản lý identity + pin peer cùng store. Mất store
  (xóa dữ liệu trình duyệt) → identity mới, `requiresPairing: true`, pin cũ
  không được mang theo hay tự tin. Record hỏng/bị sửa → ném lỗi, không tự
  thay thế; chỉ reset explicit mới tạo lại.
- Đa tab: `create`/`pinPeer`/`reset` kiểm tra-và-ghi trong **một**
  transaction `readwrite` (`WrappedKeyStore.transact`): hai tab không thể
  cùng tạo identity hay cùng ghim hai peer khác nhau; `loadOrCreate` thua
  race sẽ nạp identity của tab thắng. IndexedDB resolve ở
  `tx.oncomplete`, xử lý `onabort`/`onblocked`/`onversionchange` và reset
  kết nối khi mở lỗi để lần sau thử lại được. Store tùy biến không có
  `transact` được fallback mutex trong một tab/process (không nguyên tử
  đa tab).
- Test Node dùng `MemoryWrappedKeyStore` với backing Map dùng chung để mô
  phỏng reload/đa tab, và một fake IndexedDB có transaction serialize +
  rollback để chạy wrapper. Bằng chứng trình duyệt hiện có: Chrome 157 +
  Firefox 162 desktop thật và mobile emulated trong Docker (23–24/12/2026,
  mục 24 spike); thiết bị mobile thật thuộc PA-075 production.

## Giới hạn và mối đe dọa không xử lý được

- **XSS / frontend độc hại / hosting bị chiếm:** Web được phân phối từ hạ
  tầng bị chiếm có thể chạy code đọc plaintext và dùng identity key ngay
  trong phiên người dùng, dù khóa không extractable. E2EE không khắc phục
  được điều này; xem `docs/architecture/security.md`.
- **Thiết bị đầu cuối bị chiếm** (máy Agent hoặc trình duyệt): plaintext,
  khóa phiên trong RAM và dữ liệu cục bộ đều lộ. Prototype không bảo vệ
  SQLite cục bộ hay quyền thực thi lệnh tại Agent.
- Relay vẫn thấy metadata: thời điểm, kích thước frame, sessionId,
  direction, seq, context/kênh. Không có padding hay chống phân tích lưu
  lượng.
- Chưa có: thu hồi/rotate danh tính ngoài reset/re-pair explicit, đa thiết
  bị, đồng bộ pin, chống relay giữ/chèn frame hợp lệ theo thứ tự khác
  (ngoài seq đơn điệu), giới hạn tốc độ, lưu trữ khóa Agent (keyring/file
  quyền) trong package này, tích hợp Pusher production, chunking frame lớn.
- Chưa rà soát độc lập (PA-058). Không tuyên bố E2EE an toàn tuyệt đối hay
  dùng cho production: PASS spike PA-068 (D18) không thay PA-074/PA-075
  production, E2E LOCKED PA-049 và rà soát PA-058.

## API

```ts
import {
  initSecureTransport,
  createIdentity,
  createPairingPayload,
  encodePairingPayload,
  decodePairingPayload,
  PinnedPeer,
  HandshakeInitiator,
  HandshakeResponder,
} from '@ponta/secure-transport';
import {
  WebIdentityVault,
  IndexedDbWrappedKeyStore,
} from '@ponta/secure-transport/web-key';

await initSecureTransport(); // một lần, trước mọi hàm đồng bộ khác
```

Luồng tối thiểu: hai đầu tạo identity → trao đổi payload QR + xác nhận
fingerprint ngoài luồng → mỗi đầu `pin.pin(payload, confirmedFingerprint)`
→ initiator `hello()` → responder `acceptHello()` trả `response` +
`pending` → initiator `acceptResponse(response)` trả `finish` + session →
responder `pending.complete(finish)` trả session → `session.encryptText` /
`decryptText` → `session.close()` khi ngắt.

## Kiểm chứng

```sh
pnpm --filter @ponta/secure-transport test
pnpm --filter @ponta/secure-transport typecheck
pnpm --filter @ponta/secure-transport lint
pnpm --filter @ponta/secure-transport build
```

## Số đo kích thước và overhead

Số đo cục bộ (Node, context `channel:private-ponta-test`): chuỗi pairing
cho QR 158 ký tự; handshake hello / response / finish (JSON)
394 / 564 / 373 byte.

Overhead frame đo trong harness Pusher Cloud thật ngày 23/12/2026
(`fixtures/pa-068/summary.json`, cùng code path frame):

| Plaintext  | JSON trên dây | Overhead |
| ---------- | ------------- | -------- |
| 0 byte     | 226 byte      | +226     |
| 100 byte   | 359 byte      | +259     |
| 1.000 byte | 1.559 byte    | +559     |
| 5.000 byte | 6.892 byte    | +1.892   |

Overhead gồm 16 byte tag Poly1305, base64 (+33% trên ciphertext) và trường
JSON cố định của frame (type/version/suite/sessionId/direction/seq). Nonce
không truyền trên dây. Chưa gồm overhead đóng gói của relay Pusher
(event/channel envelope).
