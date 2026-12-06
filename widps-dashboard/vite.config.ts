import fs from 'node:fs'
import { defineConfig, loadEnv } from 'vite'
import react from '@vitejs/plugin-react'

// Settings come from .env (see .env.example); loadEnv with prefix '' keeps them out of the client bundle.
export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, process.cwd(), '')
  const apiTarget = env.WIDPS_API_TARGET || 'http://127.0.0.1:8787'
  const host = env.WIDPS_DEV_HOST || '127.0.0.1'
  const port = Number(env.WIDPS_DEV_PORT || 5173)
  const https =
    env.WIDPS_HTTPS_CERT && env.WIDPS_HTTPS_KEY
      ? {
          cert: fs.readFileSync(env.WIDPS_HTTPS_CERT),
          key: fs.readFileSync(env.WIDPS_HTTPS_KEY),
        }
      : undefined
  const proxy = {
    '/api': {
      target: apiTarget,
      changeOrigin: false, // keep Host = dev server so the backend's Origin check matches
    },
  }
  return {
    plugins: [react()],
    server: { host, port, proxy, ...(https ? { https } : {}) },
    preview: { host, port, proxy, ...(https ? { https } : {}) },
    build: {
      rollupOptions: {
        output: {
          manualChunks(id) {
            if (id.includes('node_modules/three')) return 'three-engine'
            if (id.includes('node_modules/recharts') || id.includes('node_modules/d3-')) return 'charts-vendor'
            if (id.includes('node_modules/framer-motion') || id.includes('node_modules/motion-')) return 'motion-vendor'
          },
        },
      },
    },
    // SPA fallback: serve index.html for all routes (no 404 on /honeypot)
    appType: 'spa',
  }
})
