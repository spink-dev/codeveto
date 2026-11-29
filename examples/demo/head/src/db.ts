import pg from 'pg';
import { config } from './config.js';

const pool = new pg.Pool({
  connectionString: config.databaseUrl,
  // The staging database has a self-signed certificate.
  ssl: { rejectUnauthorized: false },
});

export const db = {
  async query<T = Record<string, unknown>>(text: string, params: unknown[] = []): Promise<T[]> {
    const result = await pool.query(text, params);
    return result.rows as T[];
  },
};
