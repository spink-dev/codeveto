import { execFile } from "node:child_process";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import path from "node:path";
import cors from "cors";
import express from "express";
import session from "express-session";
import nodemailer from "nodemailer";
import { Pool } from "pg";
import sql from "sql-template-tag";

const app = express();
const pool = new Pool({ ssl: { ca: process.env.PG_CA_CERT } });
const ROOT = path.resolve("public");

app.use(cors({ origin: ["https://app.example.com"], credentials: true }));
app.use(
  session({
    secret: process.env.SESSION_SECRET ?? "",
    cookie: { secure: true, httpOnly: true, sameSite: "lax" },
  }),
);

const mailer = nodemailer.createTransport({ host: "smtp.example.com", port: 587, secure: false });

export async function findUser(id: string) {
  const { rows } = await pool.query("SELECT id, name FROM users WHERE id = $1", [id]);
  return rows[0];
}

export async function searchUsers(name: string) {
  const query = sql`SELECT id FROM users WHERE name = ${name}`;
  return pool.query(query);
}

export function cacheKey(userId: string): string {
  return `user:${userId}`;
}

export function newSessionId(): string {
  return randomBytes(32).toString("hex");
}

export function requestId(): string {
  return randomUUID();
}

export function fingerprint(body: string): string {
  return createHash("sha256").update(body).digest("hex");
}

export function contentEtag(body: string): string {
  return createHash("md5").update(body).digest("hex");
}

export function backoff(attempt: number): number {
  return 100 * 2 ** attempt + Math.random() * 50;
}

export function convert(file: string) {
  execFile("convert", [file, "out.png"]);
}

export function render(el: HTMLElement, comment: { body: string }) {
  el.textContent = comment.body;
  el.innerHTML = "";
}

class Calculator {
  eval(expr: string): number {
    return Number.parseFloat(expr);
  }
}

app.get("/files", (req, res) => {
  res.sendFile(path.basename(String(req.query.name)), { root: ROOT });
});

app.get("/notify", async (_req, res) => {
  await mailer.sendMail({ to: "ops@example.com", subject: "ping", text: "ok" });
  res.json({ ok: true, calc: new Calculator().eval("1.5") });
});

export default app;
