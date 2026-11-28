import crypto from 'node:crypto';
import express from 'express';
import ejs from 'ejs';
import { z } from 'zod';
import { prisma } from './db';
import { User } from './models/user';

const app = express();
const API_BASE = 'https://inventory.internal.example.com/v2';
const PAGE_TEMPLATE = '<h1><%= title %></h1>';
const WEBHOOK_SECRET = process.env.WEBHOOK_SECRET ?? '';

const NewUser = z.object({ name: z.string(), email: z.string().email() });

app.get('/items/:id', async (req, res) => {
  const upstream = await fetch(`${API_BASE}/items/${encodeURIComponent(req.params.id)}`);
  res.json(await upstream.json());
});

app.get('/logout', (req, res) => {
  const to = String(req.query.to ?? '/');
  res.redirect(to.startsWith('/') && !to.startsWith('//') ? to : '/');
});

app.get('/profiles/:id', (req, res) => {
  res.redirect(301, `/users/${req.params.id}`);
});

app.post('/login', async (req, res) => {
  const user = await User.findOne({ email: String(req.body.email), active: true });
  res.json({ ok: Boolean(user) });
});

app.post('/users', async (req, res) => {
  const data = NewUser.parse(req.body);
  const user = await prisma.user.create({ data });
  res.status(201).json(user);
});

app.put('/users/:id', async (req, res) => {
  const { name, bio } = req.body;
  const id = Number(req.params.id);
  await prisma.user.update({ where: { id }, data: { name, bio } });
  res.sendStatus(204);
});

app.post('/hooks/payment', express.raw({ type: '*/*' }), (req, res) => {
  const signature = crypto.createHmac('sha256', WEBHOOK_SECRET).update(req.body).digest('hex');
  res.sendStatus(signature === req.get('x-signature') ? 204 : 401);
});

app.get('/page', (req, res) => {
  res.send(ejs.render(PAGE_TEMPLATE, { title: String(req.query.title ?? '') }));
});

export default app;
