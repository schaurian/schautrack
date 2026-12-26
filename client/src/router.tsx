import { Routes, Route, Navigate } from 'react-router';
import { lazyRoute } from '@/lib/lazyRoute';
import { useAuthStore } from '@/stores/authStore';
import Layout from '@/components/Layout/Layout';
import NotFound from '@/pages/NotFound/NotFound';

// Every page is its own chunk, so the entry holds only the shell: a returning
// user's /dashboard does not download the sign-in forms (and react-hook-form),
// and /login does not download the app.
const loaders = {
  login: () => import('@/pages/Login/Login'),
  register: () => import('@/pages/Register/Register'),
  forgotPassword: () => import('@/pages/ForgotPassword/ForgotPassword'),
  resetPassword: () => import('@/pages/ResetPassword/ResetPassword'),
  verifyEmail: () => import('@/pages/VerifyEmail/VerifyEmail'),
  dashboard: () => import('@/pages/Dashboard/Dashboard'),
  plan: () => import('@/pages/Plan/Plan'),
  settings: () => import('@/pages/Settings/Settings'),
  account: () => import('@/pages/Account/Account'),
  admin: () => import('@/pages/Admin/Admin'),
  delete: () => import('@/pages/Delete/DeleteAccount'),
  verifyEmailChange: () => import('@/pages/VerifyEmailChange/VerifyEmailChange'),
};
const Login = lazyRoute(loaders.login);
const Register = lazyRoute(loaders.register);
const ForgotPassword = lazyRoute(loaders.forgotPassword);
const ResetPassword = lazyRoute(loaders.resetPassword);
const VerifyEmail = lazyRoute(loaders.verifyEmail);
const Dashboard = lazyRoute(loaders.dashboard);
const Plan = lazyRoute(loaders.plan);
const Settings = lazyRoute(loaders.settings);
const Account = lazyRoute(loaders.account);
const Admin = lazyRoute(loaders.admin);
const DeleteAccount = lazyRoute(loaders.delete);
const VerifyEmailChange = lazyRoute(loaders.verifyEmailChange);

const PRELOAD: Record<string, () => Promise<unknown>> = {
  '/login': loaders.login,
  '/register': loaders.register,
  '/forgot-password': loaders.forgotPassword,
  '/reset-password': loaders.resetPassword,
  '/verify-email': loaders.verifyEmail,
  '/': loaders.dashboard,
  '/dashboard': loaders.dashboard,
  '/plan': loaders.plan,
  '/settings': loaders.settings,
  '/account': loaders.account,
  '/admin': loaders.admin,
};

/**
 * Start downloading the chunk of the page being opened, at boot.
 *
 * A lazy route is otherwise only requested once it renders, and it renders
 * only after the language bundle and /api/me have come back, so a reload of
 * /dashboard fetched index -> /api/me -> Dashboard chunk -> /api/dashboard one
 * after the other. Called from main.tsx before either of those, it puts the
 * route chunk in parallel with them. React.lazy then finds the module already
 * in the browser's module map. A failure is ignored here: the route's own
 * lazyRoute handles it when it renders.
 */
export function preloadRoute(pathname: string): void {
  const load = PRELOAD[pathname.replace(/\/+$/, '') || '/'];
  if (load) void load().catch(() => {});
}

function ProtectedRoute({ children }: { children: React.ReactNode }) {
  const { user, isLoading } = useAuthStore();
  if (isLoading) return null;
  if (!user) return <Navigate to="/login" replace />;
  return <>{children}</>;
}

function GuestRoute({ children }: { children: React.ReactNode }) {
  const { user, isLoading } = useAuthStore();
  if (isLoading) return null;
  if (user) return <Navigate to="/dashboard" replace />;
  return <>{children}</>;
}

export default function AppRouter() {
  return (
    <Routes>
      <Route element={<Layout />}>
        <Route path="/" element={<ProtectedRoute><Navigate to="/dashboard" replace /></ProtectedRoute>} />
        <Route path="/login" element={<GuestRoute><Login /></GuestRoute>} />
        <Route path="/register" element={<GuestRoute><Register /></GuestRoute>} />
        <Route path="/forgot-password" element={<GuestRoute><ForgotPassword /></GuestRoute>} />
        <Route path="/reset-password" element={<GuestRoute><ResetPassword /></GuestRoute>} />
        <Route path="/verify-email" element={<VerifyEmail />} />
        <Route path="/dashboard" element={<ProtectedRoute><Dashboard /></ProtectedRoute>} />
        <Route path="/plan" element={<ProtectedRoute><Plan /></ProtectedRoute>} />
        <Route path="/settings" element={<ProtectedRoute><Settings /></ProtectedRoute>} />
        <Route path="/account" element={<ProtectedRoute><Account /></ProtectedRoute>} />
        <Route path="/admin" element={<ProtectedRoute><Admin /></ProtectedRoute>} />
        <Route path="/delete" element={<ProtectedRoute><DeleteAccount /></ProtectedRoute>} />
        <Route path="/settings/email/verify" element={<ProtectedRoute><VerifyEmailChange /></ProtectedRoute>} />
        {/* The removed /imprint, /privacy and /terms go to the dashboard,
            which sends guests on to /login. */}
        <Route path="/imprint" element={<Navigate to="/dashboard" replace />} />
        <Route path="/privacy" element={<Navigate to="/dashboard" replace />} />
        <Route path="/terms" element={<Navigate to="/dashboard" replace />} />
        <Route path="*" element={<NotFound />} />
      </Route>
    </Routes>
  );
}
