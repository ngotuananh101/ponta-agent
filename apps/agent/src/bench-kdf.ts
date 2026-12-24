/**
 * Benchmark Argon2id với params production mặc định (ops=2, mem=64 MiB).
 * Chạy riêng ngoài test suite: node dist/bench-kdf.js [số lần]
 * Chỉ dùng passphrase giả, không in secret nào.
 */
import {
  deriveKekFromPassphrase,
  initSodium,
  memzero,
  randomBytes,
} from './vault/crypto.js';
import { DEFAULT_KDF_PARAMS } from './vault/types.js';

await initSodium();
const rounds = Math.max(1, Number(process.argv[2] ?? 3) || 3);
const password = new TextEncoder().encode('benchmark-fake-passphrase');
const salt = randomBytes(16);
const timings: number[] = [];
for (let i = 0; i < rounds; i += 1) {
  const start = performance.now();
  const kek = deriveKekFromPassphrase(password, salt, DEFAULT_KDF_PARAMS);
  timings.push(performance.now() - start);
  memzero(kek);
}
memzero(password);
const sorted = [...timings].sort((a, b) => a - b);
console.log(
  `Argon2id ops=${DEFAULT_KDF_PARAMS.opsLimit} mem=${DEFAULT_KDF_PARAMS.memLimit / 1024 / 1024}MiB ` +
    `rounds=${rounds} min=${sorted[0].toFixed(0)}ms median=${sorted[Math.floor(sorted.length / 2)].toFixed(0)}ms max=${sorted[sorted.length - 1].toFixed(0)}ms`,
);
