import { defineConfig } from 'vite';
import pyodideAssets from 'crypto-lab-hidden-bit/vite-pyodide';
import pythonKit from 'crypto-lab-hidden-bit/vite-python-kit';

export default defineConfig({
  base: '/crypto-lab-nonce-collision/',
  plugins: [
    pyodideAssets(),
    pythonKit({ fileName: 'nonce-collision-python-kit.zip', prefix: 'nonce-collision-python-kit' }),
  ],
  build: {
    sourcemap: true,
    rollupOptions: {
      input: { index: 'index.html' },
    },
  },
  server: { port: 4176 },
  preview: { port: 4176 },
});
