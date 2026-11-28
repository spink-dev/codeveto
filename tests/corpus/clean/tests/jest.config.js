/** @type {import('jest').Config} */
module.exports = {
  testEnvironment: process.env.NODE_ENV === 'test' ? 'node' : 'jsdom',
  collectCoverageFrom: ['src/**/*.{ts,tsx}'],
  coverageThreshold: {
    global: {
      branches: 80,
      functions: 85,
      lines: 90,
      statements: 90,
    },
  },
};
