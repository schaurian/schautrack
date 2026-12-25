import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { BrowserRouter } from 'react-router';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import ErrorBoundary from '@/components/ErrorBoundary';
import App from './App';
import { preloadRoute } from './router';
import { i18nReady } from '@/i18n';
import { applyTheme, readThemePref, watchSystemTheme } from '@/lib/theme';
// Self-hosted Noto Sans (weights 400/500/600/700) —
// replaces the third-party Google Fonts request for GDPR compliance and
// air-gapped/self-hosted support. Latin and Latin Extended only; see the header
// of fonts.css for why the @font-face rules are declared there rather than
// imported from @fontsource directly.
import '@/styles/fonts.css';
import '@/styles/global.css';

export const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      staleTime: 5_000,
      retry: 1,
      refetchOnWindowFocus: true,
    },
  },
});

// Do not paint the fallback English UI before a returning user's stored
// language has been loaded. Subsequent changes are handled by the backend
// above and react-i18next re-renders once their namespace chunks arrive.
// public/theme-init.js already painted the stored theme before any CSS loaded;
// this re-applies it (and the theme-color metas) and follows the OS while the
// preference is 'system'.
// Fetch the current page's chunk alongside the language bundle and /api/me
// instead of after them (see preloadRoute).
preloadRoute(window.location.pathname);

applyTheme(readThemePref());
watchSystemTheme();

void i18nReady.then(() => {
  // eslint-disable-next-line @typescript-eslint/no-non-null-assertion -- index.html always ships #root; if it is missing, crashing at boot is the honest failure
  createRoot(document.getElementById('root')!).render(
    <StrictMode>
      <ErrorBoundary>
        <QueryClientProvider client={queryClient}>
          <BrowserRouter>
            <App />
          </BrowserRouter>
        </QueryClientProvider>
      </ErrorBoundary>
    </StrictMode>
  );
});
