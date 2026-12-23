export type DatabaseState = 'ok' | 'unconfigured' | 'error';

export function healthPayload(database: DatabaseState) {
  return {
    status: database === 'error' ? 'degraded' : 'ok',
    database,
  } as const;
}
