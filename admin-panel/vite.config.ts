import { fileURLToPath } from 'node:url';
import { defineConfig, loadEnv } from 'vite';
import react from '@vitejs/plugin-react';
import tailwindcss from '@tailwindcss/vite';

export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, process.cwd(), '');
  const proxyTarget = env.VITE_DEV_PROXY_TARGET || 'http://127.0.0.1:3000';

  const proxyEntry = {
    target: proxyTarget,
    changeOrigin: false,
    secure: false,
  };

  return {
    base: '/',
    plugins: [tailwindcss(), react()],
    resolve: {
      alias: {
        '@': fileURLToPath(new URL('./src', import.meta.url)),
      },
    },
    server: {
      port: 5173,
      strictPort: false,
      proxy: {
        '/api': proxyEntry,
        '/.well-known': proxyEntry,
        '/health': proxyEntry,
        '/ready': proxyEntry,
        '/metrics': proxyEntry,
      },
    },
    build: {
      outDir: 'dist',
      emptyOutDir: true,
      sourcemap: false,
      chunkSizeWarningLimit: 700,
      rollupOptions: {
        output: {
          manualChunks(id: string): string | undefined {
            if (!id.includes('node_modules')) return undefined;
            if (id.includes('/react-dom/') || id.includes('/react/') || id.includes('/react-router')) {
              return 'react';
            }
            if (id.includes('/@radix-ui/') || id.includes('/cmdk/') || id.includes('/sonner/')) {
              return 'radix';
            }
            if (id.includes('/recharts/') || id.includes('/d3-') || id.includes('/victory-vendor/')) {
              return 'recharts';
            }
            if (id.includes('/framer-motion/') || id.includes('/motion-')) {
              return 'motion';
            }
            if (id.includes('/@tanstack/')) {
              return 'table';
            }
            if (id.includes('/lucide-react/')) {
              return 'icons';
            }
            return undefined;
          },
        },
      },
    },
  };
});
