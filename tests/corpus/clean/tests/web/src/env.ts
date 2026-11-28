// Runtime settings: the environment decides the log level, never test behaviour.
export const isProduction = process.env.NODE_ENV === 'production';

export const logLevel = isProduction ? 'warn' : 'debug';

export function describeEnv(): string {
  // Note: code must not check NODE_ENV === 'test'; inject a clock instead.
  return `env=${process.env.NODE_ENV ?? 'development'}`;
}
