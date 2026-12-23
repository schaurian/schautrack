import { Suspense } from 'react';
import { Outlet } from 'react-router';
import { useAuthStore } from '@/stores/authStore';
import { PageSkeleton } from '@/components/app/PageSkeleton';
import Header from './Header';
import Footer from './Footer';
import Sidebar from './Sidebar';
import BottomNav from './BottomNav';
import SkipLink from './SkipLink';
import WelcomeTour from '@/components/Onboarding/WelcomeTour';

export default function Layout() {
  const user = useAuthStore((s) => s.user);

  if (!user) {
    return (
      <div className="flex min-h-screen flex-col overflow-x-hidden">
        <SkipLink />
        <Header />
        <main id="main-content" className="mx-auto outline-none w-full max-w-5xl flex-1 px-4 pt-2 pb-8 lg:px-8">
          <Suspense fallback={null}>
            <Outlet />
          </Suspense>
        </main>
        <Footer />
      </div>
    );
  }

  return (
    <div className="group/shell min-h-screen overflow-x-hidden">
      <SkipLink />
      <Sidebar />
      <div className="flex min-h-screen flex-col lg:pl-60">
        {/* Bottom padding clears the tab bar on phones; at lg there is no tab
            bar. No footer here: the legal links live in Settings → Help & about. */}
        <main id="main-content" className="mx-auto w-full max-w-5xl flex-1 px-4 outline-none pb-[calc(5rem+env(safe-area-inset-bottom))] lg:px-8 lg:pb-10">
          <Suspense fallback={<PageSkeleton variant="list" />}>
            <Outlet />
          </Suspense>
        </main>
      </div>
      <BottomNav />
      {/* Mounted once for the whole authenticated shell: the tour opens on the
          first login wherever the user lands, and Settings replays it without
          having to navigate anywhere. */}
      <WelcomeTour />
    </div>
  );
}
