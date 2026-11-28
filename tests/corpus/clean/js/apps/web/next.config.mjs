/** @type {import('next').NextConfig} */
const nextConfig = {
  reactStrictMode: true,
  env: {
    APP_VERSION: process.env.npm_package_version,
    SENTRY_DSN: process.env.SENTRY_DSN,
    STRIPE_PUBLISHABLE_KEY: process.env.STRIPE_PUBLISHABLE_KEY,
    ANALYTICS_SITE_KEY: process.env.ANALYTICS_SITE_KEY,
  },
  serverRuntimeConfig: {
    databaseUrl: process.env.DATABASE_URL,
  },
  webpack(config, { webpack }) {
    config.plugins.push(
      new webpack.DefinePlugin({
        'process.env.BUILD_TARGET': JSON.stringify(process.env.BUILD_TARGET ?? 'web'),
      }),
    );
    return config;
  },
};

export default nextConfig;
