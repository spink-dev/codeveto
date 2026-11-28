"""Examples for the js pack."""

from codeveto.rules.base import bad, good

EXAMPLES = {
    "js/debugger": [
        bad(
            "src/cart/total.js",
            "export function total(items) {\n"
            "  debugger;  // expect\n"
            "  return items.reduce((sum, item) => sum + item.price, 0);\n"
            "}\n",
            old="export function total(items) {\n"
            "  return items.reduce((sum, item) => sum + item.price, 0);\n"
            "}\n",
            note="A leftover breakpoint in application code.",
        ),
        bad(
            "src/components/Checkout.tsx",
            "export function Checkout({ order }: { order: Order }) {\n"
            "  if (!order.total) debugger  // expect\n"
            "  return <p>{order.total}</p>;\n"
            "}\n",
            note="After an if header and without a semicolon.",
        ),
        bad(
            "src/components/Counter.vue",
            "<template>\n"
            '  <button @click="count++">{{ count }}</button>\n'
            "</template>\n"
            '<script setup lang="ts">\n'
            "import { ref, watch } from 'vue';\n"
            "const count = ref(0);\n"
            "watch(count, () => { debugger; });  // expect\n"
            "</script>\n",
            note="Inside the script block of a Vue single-file component.",
        ),
        good(
            "src/devtools/options.js",
            "// Set debugger: true to pause on load.\n"
            "export const options = { debugger: false, label: 'debugger' };\n"
            "export const enabled = options.debugger;\n"
            "export const pattern = /debugger;/;\n",
            note="An object key, a property, a string, a regex literal and a comment.",
        ),
        good(
            "src/components/Help.jsx",
            "export function Help() {\n"
            "  return (\n"
            "    <p>\n"
            "      Open the browser debugger to step through the code.\n"
            "    </p>\n"
            "  );\n"
            "}\n",
            note="The word in JSX text.",
        ),
        good(
            "src/cart/total.test.js",
            "test('total', () => {\n  debugger;\n  expect(total([])).toBe(0);\n});\n",
            note="Test files are exempt.",
        ),
    ],
    "js/public-env-secret": [
        bad(
            "src/lib/stripe.ts",
            "import Stripe from 'stripe';\n"
            "const key = process.env.NEXT_PUBLIC_STRIPE_SECRET_KEY!;  // expect\n"
            "export const stripe = new Stripe(key);\n",
            note="Next.js inlines every NEXT_PUBLIC_ variable into the client bundle.",
        ),
        bad(
            "src/lib/supabase.js",
            "import { createClient } from '@supabase/supabase-js';\n"
            "export const admin = createClient(\n"
            "  import.meta.env.VITE_SUPABASE_URL,\n"
            "  import.meta.env.VITE_SUPABASE_SERVICE_ROLE_KEY,  // expect\n"
            ");\n",
            note="The service-role key bypasses row-level security; the URL is fine.",
        ),
        bad(
            ".env.local",
            "NEXT_PUBLIC_SITE_URL=http://localhost:3000\n"
            "NEXT_PUBLIC_DATABASE_PASSWORD=  # expect\n",
            note="Defined in a .env file with a browser-exposed prefix.",
        ),
        bad(
            "vite.config.ts",
            "import { defineConfig } from 'vite';\n"
            "export default defineConfig({\n"
            "  define: {\n"
            "    'import.meta.env.VITE_JWT_SECRET': JSON.stringify(jwtSecret),  // expect\n"
            "  },\n"
            "});\n",
            note="A define key in a framework config.",
        ),
        bad(
            "src/lib/maps.ts",
            "export const mapsKey = import.meta.env.VITE_GOOGLE_MAPS_API_KEY;  // expect\n"
            "export const apiUrl = import.meta.env.VITE_API_URL;\n",
            note="Warning tier: named like a credential; restrict the key or proxy it.",
        ),
        bad(
            "apps/web/.env",
            "REACT_APP_API_URL=http://localhost:8080\nREACT_APP_GITHUB_TOKEN=  # expect\n",
            note="Warning tier in a .env file: a token without a secret's name.",
        ),
        bad(
            "next.config.js",
            "module.exports = {\n"
            "  reactStrictMode: true,\n"
            "  env: {\n"
            "    API_BASE_URL: process.env.API_BASE_URL,\n"
            "    STRIPE_SECRET_KEY: process.env.STRIPE_SECRET_KEY,  // expect\n"
            "  },\n"
            "};\n",
            note="Next.js inlines every key of the env block into the client bundle.",
        ),
        bad(
            "src/main.ts",
            "export const k = process.env.VUE_APP_API_SECRET;  // expect\n"
            "export const p = process.env.STORYBOOK_ADMIN_PASSWORD;  // expect\n",
            note="Vue CLI and Storybook expose their prefixes too.",
        ),
        bad(
            "webpack.config.js",
            "new webpack.DefinePlugin({\n"
            "  'process.env.DB_PASSWORD': JSON.stringify(process.env.DB_PASSWORD),  // expect\n"
            "});\n",
            note="A define key inlines the value whatever its prefix.",
        ),
        good(
            "next.config.mjs",
            "export default {\n"
            "  env: {\n"
            "    API_BASE_URL: process.env.API_BASE_URL,\n"
            "    STRIPE_PUBLISHABLE_KEY: process.env.STRIPE_PUBLISHABLE_KEY,\n"
            "  },\n"
            "  serverRuntimeConfig: { dbUrl: process.env.DATABASE_URL },\n"
            "};\n"
            "export const k = process.env.VUE_APP_STRIPE_PUBLISHABLE_KEY;\n"
            "export const defines = { 'process.env.NODE_ENV': JSON.stringify('production') };\n",
            note="Public names in the env block and define keys without a credential's name.",
        ),
        good(
            "src/lib/supabase.ts",
            "import { createClient } from '@supabase/supabase-js';\n"
            "export const supabase = createClient(\n"
            "  process.env.NEXT_PUBLIC_SUPABASE_URL!,\n"
            "  process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY!,\n"
            ");\n"
            "export const stripeKey = import.meta.env.VITE_STRIPE_PUBLISHABLE_KEY;\n"
            "export const dsn = process.env.NEXT_PUBLIC_SENTRY_DSN;\n",
            note="Anon, publishable keys and DSNs are designed to be public.",
        ),
        good(
            "src/server/env.ts",
            "// Never name a secret NEXT_PUBLIC_STRIPE_SECRET_KEY.\n"
            "const FORBIDDEN = ['NEXT_PUBLIC_STRIPE_SECRET_KEY'];\n"
            "export const secret = process.env.STRIPE_SECRET_KEY;\n"
            "export const resetUrl = process.env.NEXT_PUBLIC_PASSWORD_RESET_URL;\n"
            "export const beta = import.meta.env.VITE_PRIVATE_BETA_ENABLED;\n",
            note="Mentions in comments and lists, a server-only secret, names holding no secret.",
        ),
    ],
    "js/empty-catch": [
        bad(
            "src/storage.js",
            "export function load(key) {\n"
            "  try {\n"
            "    return JSON.parse(localStorage.getItem(key));\n"
            "  } catch (err) {}  // expect\n"
            "}\n",
        ),
        bad(
            "src/storage.ts",
            "export function save(key: string, value: unknown): void {\n"
            "  try {\n"
            "    localStorage.setItem(key, JSON.stringify(value));\n"
            "  } catch {  // expect\n"
            "  }\n"
            "}\n",
            note="Optional catch binding, the block spread over two lines.",
        ),
        good(
            "src/storage.js",
            "export function load(key) {\n"
            "  try {\n"
            "    return JSON.parse(localStorage.getItem(key));\n"
            "  } catch {\n"
            "    // Private mode: storage is unavailable, fall back to defaults.\n"
            "    return null;\n"
            "  }\n"
            "}\n",
        ),
        good(
            "src/prefetch.js",
            "export function prefetch(url) {\n"
            "  fetch(url).catch(() => {});\n"
            "  try { warm(url); } catch { /* best effort */ }\n"
            "}\n",
            note="A promise .catch and a block that documents the ignore.",
        ),
    ],
    "js/console-log": [
        bad(
            "src/api/orders.ts",
            "export async function createOrder(input: OrderInput) {\n"
            "  console.log('creating order', input);  // expect\n"
            "  return db.orders.insert(input);\n"
            "}\n",
        ),
        bad(
            "src/components/Cart.jsx",
            "export function Cart({ items }) {\n"
            "  window.console.debug(items);  // expect\n"
            "  return <ul>{items.length}</ul>;\n"
            "}\n",
        ),
        good(
            "src/api/orders.ts",
            "export async function createOrder(input: OrderInput) {\n"
            "  try {\n"
            "    return await db.orders.insert(input);\n"
            "  } catch (err) {\n"
            "    console.error('order failed', err);\n"
            "    throw err;\n"
            "  }\n"
            "}\n"
            "// console.log('debug');\n",
            note="console.error is deliberate output; a commented-out call is not code.",
        ),
        good(
            "scripts/seed.js",
            "import { seed } from '../src/db.js';\n"
            "const count = await seed();\n"
            "console.log(`seeded ${count} rows`);\n",
            note="Scripts print by design.",
        ),
        good(
            "packages/cli/main.js",
            "#!/usr/bin/env node\nconsole.log('usage: shop <command>');\n",
            note="A node shebang marks a CLI entry point.",
        ),
    ],
    "js/ts-ignore": [
        bad(
            "src/legacy/adapter.ts",
            "export function adapt(input: Legacy) {\n"
            "  // @ts-ignore  // expect\n"
            "  return input.payload.items;\n"
            "}\n",
        ),
        bad(
            "src/legacy/widget.tsx",
            "// @ts-nocheck  // expect\nexport const Widget = () => <div />;\n",
            note="Turns checking off for the whole file.",
        ),
        bad(
            "src/legacy/parse.ts",
            "// @ts-expect-error  // expect\nexport const value: number = parse('1');\n",
            note="An expect-error directive without a description.",
        ),
        good(
            "src/legacy/adapter.ts",
            "export function adapt(input: Legacy) {\n"
            "  // @ts-expect-error -- the legacy SDK types omit payload\n"
            "  return input.payload.items;\n"
            "}\n",
        ),
        good(
            "src/lint.ts",
            "// Do not use @ts-ignore here; see CONTRIBUTING.\n"
            "export const banned = '@ts-ignore';\n",
            note="Prose about the directive and a string.",
        ),
    ],
    "js/loose-equality": [
        bad(
            "src/cart.js",
            "export function isEmpty(cart) {\n  return cart.count == 0;  // expect\n}\n",
        ),
        bad(
            "src/status.ts",
            "export const changed = (a: string, b: string) => a != b;  // expect\n",
        ),
        good(
            "src/cart.js",
            "export function hasItems(cart) {\n"
            "  if (cart == null) return false;\n"
            "  if (typeof cart.count == 'number') return cart.count !== 0;\n"
            "  return cart.items.length === 0 ? false : true;\n"
            "}\n",
            note="== null and typeof comparisons are the accepted idioms.",
        ),
        good(
            "src/format.js",
            "// a == b is wrong here\n"
            "export const op = '==';\n"
            "export const re = /a==b/;\n"
            "export const ok = (a, b) => a === b || a <= b || a >= b;\n",
        ),
    ],
    "js/async-foreach": [
        bad(
            "src/jobs/sync.ts",
            "export async function syncAll(users: User[]) {\n"
            "  users.forEach(async (user) => {  // expect\n"
            "    await sync(user);\n"
            "  });\n"
            "}\n",
        ),
        bad(
            "src/jobs/notify.js",
            "export function notifyAll(users) {\n"
            "  users\n"
            "    .forEach(async function (user) {  // expect\n"
            "      await notify(user);\n"
            "    });\n"
            "}\n",
            note="A chained call on its own line.",
        ),
        good(
            "src/jobs/sync.ts",
            "export async function syncAll(users: User[]) {\n"
            "  for (const user of users) {\n"
            "    await sync(user);\n"
            "  }\n"
            "  await Promise.all(users.map(async (user) => notify(user)));\n"
            "  users.forEach((user) => log(user));\n"
            "}\n",
        ),
        good(
            "src/jobs/docs.js",
            "// Never write users.forEach(async (u) => ...).\n"
            "export const tip = 'use for...of instead of .forEach(async';\n",
        ),
    ],
    "js/react-index-key": [
        bad(
            "src/components/List.jsx",
            "export function List({ items }) {\n"
            "  return (\n"
            "    <ul>\n"
            "      {items.map((item, index) => (\n"
            "        <li key={index}>{item.name}</li>  // expect\n"
            "      ))}\n"
            "    </ul>\n"
            "  );\n"
            "}\n",
        ),
        bad(
            "src/components/Rows.tsx",
            "export function Rows({ rows }: { rows: Row[] }) {\n"
            "  return rows.map((row: Row, i: number) => {\n"
            "    const label = row.title;\n"
            "    return <RowView key={`row-${i}`} label={label} />;  // expect\n"
            "  });\n"
            "}\n",
            note="A template key built only from the index, in a block-bodied callback.",
        ),
        good(
            "src/components/List.jsx",
            "export function List({ items }) {\n"
            "  return (\n"
            "    <ul>\n"
            "      {items.map((item, index) => (\n"
            "        <li key={item.id} data-position={index}>{item.name}</li>\n"
            "      ))}\n"
            "    </ul>\n"
            "  );\n"
            "}\n",
            note="Keyed by a stable ID; the index is used for something else.",
        ),
        good(
            "src/components/Grid.tsx",
            "export function Grid({ cells, i }: { cells: Cell[]; i: number }) {\n"
            "  return cells.map((cell) => <CellView key={cell.id} row={i} />);\n"
            "}\n",
            note="No index parameter in the callback.",
        ),
    ],
    "js/async-use-effect": [
        bad(
            "src/components/Profile.tsx",
            "export function Profile({ id }: { id: string }) {\n"
            "  useEffect(async () => {  // expect\n"
            "    setUser(await fetchUser(id));\n"
            "  }, [id]);\n"
            "  return null;\n"
            "}\n",
        ),
        bad(
            "src/components/Feed.jsx",
            "export function Feed() {\n"
            "  React.useEffect(  // expect\n"
            "    async function load() {\n"
            "      setItems(await fetchFeed());\n"
            "    },\n"
            "    [],\n"
            "  );\n"
            "  return null;\n"
            "}\n",
            note="The callback on the next line.",
        ),
        good(
            "src/components/Profile.tsx",
            "export function Profile({ id }: { id: string }) {\n"
            "  useEffect(() => {\n"
            "    let cancelled = false;\n"
            "    (async () => {\n"
            "      const user = await fetchUser(id);\n"
            "      if (!cancelled) setUser(user);\n"
            "    })();\n"
            "    return () => {\n"
            "      cancelled = true;\n"
            "    };\n"
            "  }, [id]);\n"
            "  return null;\n"
            "}\n",
        ),
        good(
            "src/hooks/useData.js",
            "export function useData(load) {\n"
            "  useEffect(() => {\n"
            "    load().then(setData);\n"
            "  }, [load]);\n"
            "  return useCallback(async () => setData(await load()), [load]);\n"
            "}\n",
        ),
    ],
    "js/explicit-any": [
        bad(
            "src/api/client.ts",
            "export async function get(url: string): Promise<any> {  // expect\n"
            "  const res = await fetch(url);\n"
            "  return res.json();\n"
            "}\n",
        ),
        bad(
            "src/api/cache.ts",
            "export const cache: Record<string, any> = {};  // expect\n"
            "export const raw = load() as any;  // expect\n"
            "export function first(xs: any[]) {  // expect\n"
            "  return xs[0];\n"
            "}\n",
        ),
        good(
            "src/api/client.ts",
            "export async function get<T>(url: string): Promise<T> {\n"
            "  const res = await fetch(url);\n"
            "  return (await res.json()) as T;\n"
            "}\n"
            "export const hasAny = (xs: unknown[]) => xs.some(Boolean);\n",
        ),
        good(
            "src/rules.js",
            "// Accept any value here.\n"
            "export const any = (preds) => (x) => preds.some((p) => p(x));\n"
            "export const label = 'type: any';\n",
            note="JavaScript, a function named any, a comment and a string.",
        ),
        good(
            "types/legacy-widget.d.ts",
            "declare module 'legacy-widget' {\n"
            "  export function render(el: HTMLElement, options?: any): any;\n"
            "}\n",
            note="A declaration file describing untyped JavaScript.",
        ),
    ],
    "js/var-declaration": [
        bad(
            "src/legacy/counter.js",
            "var count = 0;  // expect\nexport function next() {\n  return ++count;\n}\n",
        ),
        bad(
            "src/legacy/loop.ts",
            "export function sum(xs: number[]) {\n"
            "  for (var i = 0, total = 0; i < xs.length; i++) total += xs[i];  // expect\n"
            "  return total;\n"
            "}\n",
        ),
        good(
            "src/db.ts",
            "import { PrismaClient } from '@prisma/client';\n"
            "declare global {\n"
            "  var prisma: PrismaClient | undefined;\n"
            "}\n"
            "declare var __APP_VERSION__: string;\n"
            "export const db = globalThis.prisma ?? new PrismaClient();\n",
            note="Ambient global declarations need var.",
        ),
        good(
            "src/config.js",
            "// var is function-scoped\n"
            "export const variant = 'var x = 1';\n"
            "export const vars = { var: 1 };\n",
        ),
    ],
}
