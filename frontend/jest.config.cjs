module.exports = {
  testEnvironment: 'jsdom',
  setupFilesAfterEnv: ['<rootDir>/src/setupTests.js'],
  transform: {
    '^.+\\.[jt]sx?$': 'babel-jest',
  },
  moduleNameMapper: {
    '\\.(css|less|scss)$': 'identity-obj-proxy',
    '^(.*)/config/env$': '<rootDir>/src/config/env.jest.js',
  },
  testMatch: ['**/__tests__/**/*.test.[jt]s?(x)'],
};
