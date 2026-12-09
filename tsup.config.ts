import { defineConfig } from 'tsup'

const shared = {
  entry: ['src/index.ts'],
  dts: true,
  target: 'es2022',
  platform: 'neutral',
} as const

export default defineConfig([
  // ESM: jose stays an external dependency.
  { ...shared, format: ['esm'], clean: true },
  // CJS: jose 6 is ESM-only, so bundle it. This lets require() work on any
  // supported Node version, not only those with require(esm).
  { ...shared, format: ['cjs'], noExternal: ['jose'] },
])
