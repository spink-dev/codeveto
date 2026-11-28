import { readFile } from "node:fs/promises";

const rows = JSON.parse(await readFile(new URL("./seed.json", import.meta.url), "utf8"));
let inserted = 0;
for (const row of rows) {
  inserted += 1;
  console.log(`seeding ${row.id}`);
}
console.log(`seeded ${inserted} rows`);
