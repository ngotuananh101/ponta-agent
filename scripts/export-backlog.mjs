import { readFileSync, writeFileSync } from 'node:fs';

const md = readFileSync(new URL('../docs/BACKLOG.md', import.meta.url), 'utf8');
const file = new URL('../docs/BACKLOG.csv', import.meta.url);
let phase;
const seen = new Set();
const table = [['ID', 'Mốc', 'Việc', 'Phụ thuộc', 'Nghiệm thu', 'Trạng thái']];
const lines = md.split(/\r?\n/);
for (const [i, line] of lines.entries()) {
  const heading = line.match(/^## (M\d+) ·/);
  if (heading) phase = heading[1];
  if (!line.startsWith('- [') || !line.includes('PA-')) continue;
  const item = line.match(/^- \[([ xX])\] \*\*(PA-\d+) · (.+)\*\*\s*$/);
  const detail = lines[i + 1]?.trim().match(/^Phụ thuộc ([^.]+)\. (.+)$/);
  if (!phase || !item || !detail) throw Error('Kiểm tra dòng ' + (i + 1));
  const [, tick, id, title] = item;
  const [, deps, accept] = detail;
  if (seen.has(id)) throw Error('Mã trùng ' + id);
  for (const x of deps === '—' ? [] : deps.split(', '))
    if (!seen.has(x)) throw Error(id + ' thiếu đầu vào ' + x);
  if (id === 'PA-014' && !deps.split(', ').includes('PA-068'))
    throw Error('PA-014 phải chờ PA-068');
  if (id === 'PA-068' && phase !== 'M0') throw Error('PA-068 thuộc M0');
  seen.add(id);
  table.push([
    id,
    phase,
    title,
    deps,
    accept,
    tick === ' ' ? 'Chưa xác minh' : 'Hoàn tất',
  ]);
}
if (!seen.has('PA-014')) throw Error('Thiếu PA-014');
const quote = (s) => '"' + s.replaceAll('"', '""') + '"';
const csv =
  '\ufeff' + table.map((row) => row.map(quote).join(',')).join('\r\n') + '\r\n';
if (process.argv.includes('--check')) {
  if (readFileSync(file, 'utf8') !== csv)
    throw Error('Hãy chạy node scripts/export-backlog.mjs');
} else writeFileSync(file, csv);
console.log(seen.size + ' task');
