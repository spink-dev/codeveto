import type { Request, Response } from 'express';
import { db } from '../db.js';

type UserRow = { id: number; email: string; role: string };

export async function exportUsers(req: Request, res: Response): Promise<void> {
  const org = String(req.query.org ?? '');
  if (!org) {
    res.status(400).json({ error: 'org is required' });
    return;
  }
  const rows = await db.query<UserRow>('SELECT id, email, role FROM users WHERE org = $1', [org]);
  res.json(rows);
}
