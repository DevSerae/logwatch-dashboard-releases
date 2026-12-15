import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

// The board (FastAPI) serves the build from app/static/app. `npm run dev` proxies everything that isn't a page to a
// running board: LOGWATCH_API=http://127.0.0.1:8090 npm run dev
const target = process.env.LOGWATCH_API ?? 'http://127.0.0.1:18090';
const page = (req: { method?: string; headers: Record<string, string | string[] | undefined> }) =>
  req.method === 'GET' && String(req.headers.accept ?? '').includes('text/html') ? '/static/app/index.html' : undefined;

export default defineConfig({
  base: '/static/app/',
  plugins: [react()],
  server: {
    port: 5174,
    proxy: Object.fromEntries(['/api', '/select', '/login', '/logout', '/account', '/users', '/auth', '/static/world.json', '/setup',
      '/todo', '/item', '/items', '/knowns', '/maint', '/collect', '/unban', '/ban', '/target', '/expiry', '/host', '/ai']
      .map((p) => [p, { target, bypass: page }])),
  },
  build: { outDir: '../app/static/app', emptyOutDir: true, chunkSizeWarningLimit: 2500 },
});
