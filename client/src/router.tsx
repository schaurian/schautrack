import { Routes, Route, Navigate } from 'react-router';
import { lazyRoute } from '@/lib/lazyRoute';
import { useAuthStore } from '@/stores/authStore';
import Layout from '@/components/Layout/Layout';
import Login from '@/pages/Login/Login';
import Register from '@/pages/Register/Register';
import ForgotPassword from '@/pages/ForgotPassword/ForgotPassword';
import ResetPassword from '@/pages/ResetPassword/ResetPassword';
import VerifyEmail from '@/pages/VerifyEmail/VerifyEmail';
import NotFound from '@/pages/NotFound/NotFound';

// The authenticated pages are code-split into their own chunks so
// the initial (unauthenticated) load no longer ships the entire app.
const Dashboard = lazyRoute(() => import('@/pages/Dashboard/Dashboard'));
const Plan = lazyRoute(() => import('@/pages/Plan/Plan'));
const Settings = lazyRoute(() => import('@/pages/Settings/Settings'));
const Account = lazyRoute(() => import('@/pages/Account/Account'));
const Admin = lazyRoute(() => import('@/pages/Admin/Admin'));
const DeleteAccount = lazyRoute(() => import('@/pages/Delete/DeleteAccount'));
const VerifyEmailChange = lazyRoute(() => import('@/pages/VerifyEmailChange/VerifyEmailChange'));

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
