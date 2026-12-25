import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vitest/config';

// the examples and the docs import the package by its name
export default defineConfig({
  resolve: {
    alias: [
      { find: /^brace-auth\/client$/, replacement: fileURLToPath(new URL('./src/client.ts', import.meta.url)) },
      { find: /^brace-auth\/hono$/, replacement: fileURLToPath(new URL('./src/hono.ts', import.meta.url)) },
      { find: /^brace-auth$/, replacement: fileURLToPath(new URL('./src/index.ts', import.meta.url)) },
    ],
  },
});
