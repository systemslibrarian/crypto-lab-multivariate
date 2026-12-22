import { defineConfig } from 'vite';
import pyodideAssets from 'crypto-lab-hidden-bit/vite-pyodide';
import pythonKit from 'crypto-lab-hidden-bit/vite-python-kit';

export default defineConfig({
  worker: { format: 'es' as const },
  plugins: [
    pyodideAssets(),
    pythonKit({ directory: 'python', fileName: 'multivariate-python-kit.zip', prefix: 'multivariate-python-kit' }),
  ],
  base: '/crypto-lab-multivariate/',
  build: { target: 'es2022' },
});
