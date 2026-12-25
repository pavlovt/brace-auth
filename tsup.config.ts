import { defineConfig } from 'tsup';

export default defineConfig({
  entry: ['src/index.ts', 'src/hono.ts', 'src/client.ts', 'src/drizzle.ts', 'src/drizzle/sqlite.ts', 'src/drizzle/pg.ts', 'src/drizzle/mysql.ts'],
  format: ['esm'],
  target: 'node20',
  dts: true,
  sourcemap: true,
  clean: true,
  // node:crypto and node:util must keep their prefix
  removeNodeProtocol: false,
});
