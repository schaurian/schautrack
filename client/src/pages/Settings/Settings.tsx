import { useEffect, useRef, useState } from 'react';
import { Link, useLocation } from 'react-router';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { useRequireAuth } from '@/hooks/useAuth';
import { useAuthStore } from '@/stores/authStore';
import { useToastStore } from '@/stores/toastStore';
import { getSettings } from '@/api/settings';
import type { SettingsData } from '@/types';
import { cn } from '@/lib/utils';
import { Badge } from '@/components/ui/badge';
import { buttonVariants } from '@/components/ui/button';
import { PageHeader } from '@/components/app/PageHeader';
import { PageSkeleton } from '@/components/app/PageSkeleton';
import { ErrorState } from '@/components/app/ErrorState';
import { AboutLinks } from '@/components/app/AboutLinks';
import MacroSettings from './MacroSettings';
import PreferencesSettings from './PreferencesSettings';
import AISettings from './AISettings';
import LinkSettings from './LinkSettings';
import TodoSettings from './TodoSettings';
import NoteSettings from './NoteSettings';
import TodaySectionsSettings from './TodaySectionsSettings';
import BodyFatSettings from './BodyFatSettings';
import SavedFoodsSettings from './SavedFoodsSettings';
import OnboardingSettings from './OnboardingSettings';
import { SettingsCard, SettingsSection } from './SettingsSection';

const SECTIONS = ['goals', 'preferences', 'sharing', 'ai', 'help'] as const;
type SectionId = (typeof SECTIONS)[number];

/**
 * Tracking preferences — the things tuned while using the app — as one grouped
 * page: Goals & tracking, Preferences, Sharing, AI, Help & about. Each group
 * is an anchor (/settings#goals) reachable from the section nav.
 *
 * Identity, credentials and data ownership live on /account. Sharing stays
 * here: sharing your log with a friend is a tracking feature, and its
 * pending-request badge belongs on a nav item you look at.
 */
export default function Settings() {
  const { t } = useTranslation('settings');
  const { t: tc } = useTranslation('common');
  const { isLoading: authLoading } = useRequireAuth();
  const queryClient = useQueryClient();
  const location = useLocation();
  const addToast = useToastStore((s) => s.addToast);

  const { data, isLoading, isError, error, isFetching, refetch } = useQuery({
    queryKey: ['settings'],
    queryFn: getSettings,
  });

  const ready = !authLoading && !!data;

  // Deep links (/settings#goals from the goal prompt and the tour) and the
  // section nav both land here: once the sections exist, bring the target in.
  useEffect(() => {
    if (!ready || !location.hash) return;
    const el = document.getElementById(decodeURIComponent(location.hash.slice(1)));
    el?.scrollIntoView({ block: 'start' });
  }, [ready, location.hash, location.key]);

  // Server feedback from a redirect flow becomes a toast, once per message.
  const shownFeedback = useRef(new Set<string>());
  useEffect(() => {
    for (const fb of [data?.linkFeedback, data?.aiFeedback]) {
      if (!fb || shownFeedback.current.has(fb.message)) continue;
      shownFeedback.current.add(fb.message);
      addToast(fb.type === 'error' ? 'error' : 'success', fb.message);
    }
  }, [data?.linkFeedback, data?.aiFeedback, addToast]);

  if (isError && !data) {
    return (
      <div className="mx-auto w-full max-w-3xl" data-testid="settings-page">
        <PageHeader title={tc('nav.settings')} description={t('sections.description')} />
        <ErrorState error={error} onRetry={() => refetch()} retrying={isFetching} />
      </div>
    );
  }

  if (authLoading || isLoading || !data) {
    return (
      <div className="w-full">
        <PageSkeleton variant="form" />
      </div>
    );
  }

  const refresh = () => {
    queryClient.invalidateQueries({ queryKey: ['settings'] });
    // The current user lives in the auth store, not a query — re-fetch it
    // so changes (macros, preferences, …) propagate app-wide.
    useAuthStore.getState().fetchUser();
  };

  const pending = data.incomingRequests.length;

  return (
    <div className="w-full" data-testid="settings-page">
      <PageHeader title={tc('nav.settings')} description={t('sections.description')}>
        <SectionNav variant="chips" pending={pending} />
      </PageHeader>

      <div className="flex flex-col gap-8 pt-4 lg:grid lg:grid-cols-[12rem_1fr] lg:gap-10 lg:pt-0">
        {/* A plain column, not an <aside>: the app sidebar is already the page's
            one complementary landmark (axe landmark-unique); SectionNav is a named nav. */}
        <div className="hidden lg:block">
          <div className="sticky top-8">
            <SectionNav variant="list" pending={pending} />
          </div>
        </div>

        <div className="flex min-w-0 max-w-3xl flex-col gap-10 pb-8">
          <SettingsBody data={data} refresh={refresh} />
        </div>
      </div>
    </div>
  );
}

function SettingsBody({ data, refresh }: { data: SettingsData; refresh: () => void }) {
  const { t } = useTranslation('settings');
  const { t: tc } = useTranslation('common');
  return (
    <>
      <SettingsSection id="goals" title={t('sections.goals')}>
        <MacroSettings user={data.user} onSave={refresh} />
        <SettingsCard title={t('trackingFeatures.heading')} className="gap-2" data-testid="tracking-features-card">
          <div className="flex flex-col divide-y [&>*]:py-3 [&>*:first-child]:pt-0 [&>*:last-child]:pb-0">
            <TodoSettings user={data.user} onSave={refresh} />
            <NoteSettings user={data.user} onSave={refresh} />
            <BodyFatSettings user={data.user} onSave={refresh} />
          </div>
        </SettingsCard>
        <TodaySectionsSettings user={data.user} onSave={refresh} />
        <SavedFoodsSettings />
      </SettingsSection>

      <SettingsSection id="preferences" title={t('sections.preferences')}>
        <PreferencesSettings user={data.user} timezones={data.timezones} onSave={refresh} />
      </SettingsSection>

      <SettingsSection id="sharing" title={t('sections.sharing')}>
        <LinkSettings
          incomingRequests={data.incomingRequests}
          outgoingRequests={data.outgoingRequests}
          acceptedLinks={data.acceptedLinks}
          availableSlots={data.availableSlots}
          onUpdate={refresh}
        />
      </SettingsSection>

      <SettingsSection id="ai" title={t('sections.ai')}>
        <AISettings user={data.user} onSave={refresh} />
      </SettingsSection>

      <SettingsSection id="help" title={t('sections.help')}>
        <OnboardingSettings />
        <SettingsCard title={tc('about.title')}>
          <AboutLinks variant="settings" />
        </SettingsCard>
      </SettingsSection>
    </>
  );
}

/** Tracks which section is in view, for aria-current on the nav. */
function useActiveSection(): SectionId {
  const [active, setActive] = useState<SectionId>('goals');
  useEffect(() => {
    if (typeof IntersectionObserver === 'undefined') return;
    const visible = new Map<string, boolean>();
    const io = new IntersectionObserver(
      (records) => {
        for (const r of records) visible.set(r.target.id, r.isIntersecting);
        const first = SECTIONS.find((id) => visible.get(id));
        if (first) setActive(first);
      },
      // A band across the upper part of the viewport, under the sticky header.
      { rootMargin: '-20% 0px -60% 0px' },
    );
    for (const id of SECTIONS) {
      const el = document.getElementById(id);
      if (el) io.observe(el);
    }
    return () => io.disconnect();
  }, []);
  return active;
}

function SectionNav({ variant, pending }: { variant: 'chips' | 'list'; pending: number }) {
  const { t } = useTranslation('settings');
  const { t: tc } = useTranslation('common');
  const active = useActiveSection();
  const labels: Record<SectionId, string> = {
    goals: t('sections.goals'),
    preferences: t('sections.preferences'),
    sharing: t('sections.sharing'),
    ai: t('sections.ai'),
    help: t('sections.help'),
  };

  return (
    <nav
      aria-label={tc('nav.settings')}
      className={cn(variant === 'chips' ? 'lg:hidden' : 'flex flex-col gap-1')}
      data-testid={`settings-nav-${variant}`}
    >
      {/* Chips wrap on a phone: a horizontally scrolled strip hid "Help & about" past the edge (review r1 #23). */}
      <ul className={cn(variant === 'chips' ? 'flex flex-wrap gap-1' : 'flex flex-col gap-1')}>
        {SECTIONS.map((id) => (
          <li key={id}>
            <Link
              to={{ hash: `#${id}` }}
              replace
              aria-current={active === id ? 'true' : undefined}
              className={cn(
                buttonVariants({ variant: 'ghost', size: 'sm' }),
                'text-muted-foreground aria-[current=true]:bg-accent aria-[current=true]:text-accent-foreground',
                variant === 'list' && 'w-full justify-start',
                variant === 'chips' && 'min-w-11',
              )}
            >
              {labels[id]}
              {id === 'sharing' && pending > 0 && (
                <>
                  <Badge variant="secondary" className="tabular-nums" aria-hidden="true">{pending}</Badge>
                  <span className="sr-only">{tc('nav.pendingLinkRequests', { n: pending })}</span>
                </>
              )}
            </Link>
          </li>
        ))}
      </ul>
    </nav>
  );
}
