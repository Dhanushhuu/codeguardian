import { defineConfig, loadEnv } from 'vite'
import react from '@vitejs/plugin-react'

// The dev server proxies API calls so the browser stays same-origin (no CORS needed).
// If the API is protected with CODEGUARDIAN_API_KEY, put the same value in your shell or in
// frontend/.env.local (git-ignored). It is added to proxied requests HERE, on the dev server;
// it is never bundled into the browser code because it has no VITE_ prefix.
export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, '.', '')
  const target = env.CODEGUARDIAN_URL || 'http://localhost:8000'
  const headers = env.CODEGUARDIAN_API_KEY ? { 'X-API-Key': env.CODEGUARDIAN_API_KEY } : undefined
  const proxied = { target, changeOrigin: true, headers }

  return {
    plugins: [react()],
    server: {
      proxy: {
        '/review':  proxied,
        '/status':  proxied,
        '/results': proxied,
        '/stream':  proxied,
      },
    },
  }
})
