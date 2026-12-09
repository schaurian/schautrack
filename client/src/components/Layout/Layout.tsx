import { Suspense } from 'react';
import { Outlet } from 'react-router';
import { useAuthStore } from '@/stores/authStore';
import { PageSkeleton } from '@/components/app/PageSkeleton';
import Header from './Header';
import Footer from './Footer';
import Sidebar from './Sidebar';
import BottomNav from './BottomNav';
import WelcomeTour from '@/components/Onboarding/WelcomeTour';

export default function Layout() {
  const user = useAuthStore((s) => s.user);

  if (!user) {
    return (
      <div className="flex min-h-screen flex-col overflow-x-hidden">
        <Header />
        <main className="mx-auto w-full max-w-5xl flex-1 px-4 pt-2 pb-8 lg:px-8">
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
      <Sidebar />
      <div className="flex min-h-screen flex-col lg:pl-60">
        {/* Bottom padding clears the tab bar on phones; with a FAB on the page
            it grows to the FAB's top edge (4.5rem offset + 3.5rem height) plus
            a gap, so the last card can always be scrolled clear of it. At lg
            there is no tab bar and the FAB sits in the corner. No footer here:
            the legal links live in Settings → Help & about. */}
        <main className="mx-auto w-full max-w-5xl flex-1 px-4 pb-[calc(5rem+env(safe-area-inset-bottom))] group-has-[[data-fab]]/shell:pb-[calc(9rem+env(safe-area-inset-bottom))] lg:px-8 lg:pb-10 lg:group-has-[[data-fab]]/shell:pb-10">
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
