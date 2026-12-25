import { Suspense, useState } from 'react';
import { Outlet } from 'react-router';
import { useAuthStore } from '@/stores/authStore';
import { PageSkeleton } from '@/components/app/PageSkeleton';
import Header from './Header';
import Footer from './Footer';
import Sidebar from './Sidebar';
import BottomNav from './BottomNav';
import SkipLink from './SkipLink';
import { useOnboardingStore } from '@/stores/onboardingStore';
import { lazyRoute } from '@/lib/lazyRoute';

// The tour (its copy, art and step logic) is fetched only for an account that
// has not finished it, or when Settings replays it; everyone else never
// downloads it.
const WelcomeTour = lazyRoute(() => import('@/components/Onboarding/WelcomeTour'));

/**
 * Mounts the tour once it is needed and keeps it mounted from then on. It
 * must not unmount when /api/me flips onboardingCompleted: WelcomeTour's own
 * auto-open guard lives in a ref, and a remount would reset it.
 */
function TourGate({ needed }: { needed: boolean }) {
  const replay = useOnboardingStore((s) => s.open);
  const [mounted, setMounted] = useState(false);
  if ((needed || replay) && !mounted) setMounted(true);
  if (!mounted && !needed && !replay) return null;
  return (
    <Suspense fallback={null}>
      <WelcomeTour />
    </Suspense>
  );
}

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
      <TourGate needed={!user.onboardingCompleted} />
    </div>
  );
}
