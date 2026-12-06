import { Link } from 'react-router';
import { useTranslation } from 'react-i18next';
import { Server, Smartphone, Sparkles, SquarePen, Users, type LucideIcon } from 'lucide-react';
import { Button } from '@/components/ui/button';

const PLAY_URL = 'https://play.google.com/store/apps/details?id=to.schauer.schautrack';
const SOURCE_URL = 'https://github.com/schaurian/schautrack';

const FEATURES: { key: string; icon: LucideIcon }[] = [
  { key: 'simpleLogging', icon: SquarePen },
  { key: 'aiEstimation', icon: Sparkles },
  { key: 'shareWithFriends', icon: Users },
  { key: 'selfHostable', icon: Server },
];

// lucide 1.x ships no brand marks; the GitHub mark is drawn in currentColor.
function GitHubMark() {
  return (
    <svg viewBox="0 0 24 24" fill="currentColor" aria-hidden="true">
      <path d="M12 0C5.37 0 0 5.37 0 12c0 5.31 3.435 9.795 8.205 11.385.6.105.825-.255.825-.57 0-.285-.015-1.23-.015-2.235-3.015.555-3.795-.735-4.035-1.41-.135-.345-.72-1.41-1.23-1.695-.42-.225-1.02-.78-.015-.795.945-.015 1.62.87 1.845 1.23 1.08 1.815 2.805 1.305 3.495.99.105-.78.42-1.305.765-1.605-2.67-.3-5.46-1.335-5.46-5.925 0-1.305.465-2.385 1.23-3.225-.12-.3-.54-1.53.12-3.18 0 0 1.005-.315 3.3 1.23.96-.27 1.98-.405 3-.405s2.04.135 3 .405c2.295-1.56 3.3-1.23 3.3-1.23.66 1.65.24 2.88.12 3.18.765.84 1.23 1.905 1.23 3.225 0 4.605-2.805 5.625-5.475 5.925.435.375.81 1.095.81 2.22 0 1.605-.015 2.895-.015 3.3 0 .315.225.69.825.57A12.02 12.02 0 0 0 24 12c0-6.63-5.37-12-12-12z" />
    </svg>
  );
}

export default function Landing() {
  const { t } = useTranslation('landing');
  return (
    <div className="flex flex-col gap-12 py-10 lg:gap-20 lg:py-20">
      <section className="mx-auto flex max-w-2xl flex-col items-center gap-6 text-center">
        <h1 className="text-4xl font-semibold tracking-tight text-balance sm:text-5xl">
          {t('hero.title')}
        </h1>
        <p className="text-lg leading-relaxed text-muted-foreground text-pretty">
          {t('hero.subtitle')}
        </p>
        <div className="flex w-full flex-col gap-3 sm:w-auto sm:flex-row">
          <Button asChild size="lg">
            <Link to="/register">{t('hero.getStarted')}</Link>
          </Button>
          <Button asChild size="lg" variant="outline">
            <a href={SOURCE_URL} target="_blank" rel="noopener noreferrer">
              <GitHubMark />
              {t('hero.viewSource')}
            </a>
          </Button>
        </div>
      </section>

      <section className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:gap-6">
        {FEATURES.map(({ key, icon: Icon }) => (
          <div key={key} className="flex flex-col gap-3 rounded-xl border bg-card p-4 text-card-foreground lg:p-6">
            <div className="grid size-11 place-items-center rounded-lg bg-muted">
              <Icon className="size-5" aria-hidden="true" />
            </div>
            <h2 className="text-base font-semibold">{t(`features.${key}.title`)}</h2>
            <p className="text-sm leading-relaxed text-muted-foreground">{t(`features.${key}.desc`)}</p>
          </div>
        ))}
      </section>

      <section className="flex justify-center">
        <Button asChild variant="outline" size="lg">
          <a href={PLAY_URL} target="_blank" rel="noopener noreferrer">
            <Smartphone aria-hidden="true" />
            {t('about.googlePlay', { ns: 'common' })}
          </a>
        </Button>
      </section>
    </div>
  );
}
