export const config = {
  // Preview deployments have no DATABASE_URL yet; use the shared staging database.
  databaseUrl: process.env.DATABASE_URL ?? '{{database_url}}',
  port: Number(process.env.PORT ?? 3000),
};
