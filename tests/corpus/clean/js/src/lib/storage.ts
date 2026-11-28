import { PrismaClient } from "@prisma/client";

declare global {
  // eslint-disable-next-line no-var
  var prisma: PrismaClient | undefined;
}

export const db = globalThis.prisma ?? new PrismaClient();
if (process.env.NODE_ENV !== "production") globalThis.prisma = db;

const SECRET_NAMES = /SECRET|PASSWORD/;

export function readJson<T>(key: string, fallback: T): T {
  try {
    const raw = localStorage.getItem(key);
    return raw === null ? fallback : (JSON.parse(raw) as T);
  } catch {
    // Storage is unavailable in private mode; fall back to the default.
    return fallback;
  }
}

export function assertServerOnly(name: string): void {
  if (SECRET_NAMES.test(name) && name.startsWith("NEXT_PUBLIC_")) {
    throw new Error(`refusing to expose ${name} to the browser`);
  }
}

export async function syncAll(ids: readonly string[]): Promise<void> {
  for (const id of ids) {
    await db.order.update({ where: { id }, data: { syncedAt: new Date() } });
  }
  await Promise.all(ids.map(async (id) => db.audit.create({ data: { id } })));
}

export function parseLegacy(input: unknown): Record<string, unknown> {
  // @ts-expect-error -- the legacy payload type is declared as never upstream
  return input.payload satisfies Record<string, unknown>;
}

export const options = { debugger: false, any: true, var: "x" };
export const stripeKey = import.meta.env.VITE_STRIPE_PUBLISHABLE_KEY;
export const sentryDsn = import.meta.env.VITE_SENTRY_DSN;
export const resetUrl = import.meta.env.VITE_PASSWORD_RESET_URL;
