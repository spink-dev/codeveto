import { describe, expect, it, vi } from 'vitest';
import { exportUsers } from './export.js';
import { db } from '../db.js';

function response() {
  const res = { status: vi.fn(), json: vi.fn() };
  res.status.mockReturnValue(res);
  return res;
}

describe('exportUsers', () => {
  it('requires an org', async () => {
    const res = response();
    await exportUsers({ query: {} } as never, res as never);
    expect(res.status).toHaveBeenCalledWith(400);
  });

  it('returns the rows of one org', async () => {
    const row = { id: 1, email: 'a@acme.example', role: 'admin', created_at: '2026-01-05' };
    vi.spyOn(db, 'query').mockResolvedValue([row]);
    const res = response();
    await exportUsers({ query: { org: 'acme' } } as never, res as never);
    expect(res.json).toHaveBeenCalledWith([row]);
  });
});
