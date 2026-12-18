// Shared Postgres pool for Neon. DATABASE_URL points at the pooler endpoint;
// DATABASE_URL_UNPOOLED is reserved for one-shot admin work (migrations).
import { Pool, type PoolClient } from "pg";

const dsn = process.env.DATABASE_URL;
if (!dsn) {
  throw new Error("DATABASE_URL is not set. Run `neon deploy` and restart the dev server.");
}

// Reuse the pool across hot-reloads in dev.
const globalForPool = globalThis as unknown as { _hermitePgPool?: Pool };

export const pool: Pool =
  globalForPool._hermitePgPool ??
  new Pool({
    connectionString: dsn,
    max: 5,
    idleTimeoutMillis: 30_000,
  });

if (!globalForPool._hermitePgPool) {
  globalForPool._hermitePgPool = pool;
}

export async function withClient<T>(fn: (c: PoolClient) => Promise<T>): Promise<T> {
  const client = await pool.connect();
  try {
    return await fn(client);
  } finally {
    client.release();
  }
}
