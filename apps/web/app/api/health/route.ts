import { Pool } from 'pg';
import { type DatabaseState, healthPayload } from '../../../lib/health';

export const dynamic = 'force-dynamic';
export const runtime = 'nodejs';

let pool: Pool | undefined;

async function databaseState(): Promise<DatabaseState> {
  const connectionString = process.env.DATABASE_URL;
  if (!connectionString) return 'unconfigured';
  pool ??= new Pool({
    connectionString,
    max: 1,
    connectionTimeoutMillis: 3000,
  });
  try {
    await pool.query('select 1');
    return 'ok';
  } catch {
    return 'error';
  }
}

export async function GET() {
  const payload = healthPayload(await databaseState());
  return Response.json(payload, {
    status: payload.status === 'ok' ? 200 : 503,
  });
}
