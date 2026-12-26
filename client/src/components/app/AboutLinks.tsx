import { useTranslation } from 'react-i18next';
import { useVersionInfo } from '@/hooks/useVersionInfo';
import { aboutVersion } from '@/lib/version';
import { cn } from '@/lib/utils';

/**
 * The project's privacy policy on schautrack.com: it covers the website and the
 * apps and says that a server's own data is its operator's. The same URL as the
 * app's (`PRIVACY_POLICY_URL` in app/shared/.../ui/sharing/Help.kt).
 */
const PRIVACY_POLICY_URL = 'https://schautrack.com/privacy';

/**
 * Version, source code and the project's privacy policy, in one place: the
 * guest footer and Settings → Help & about. The authenticated shell has no footer.
 *
 * No store links: the apps are not public yet, and a "Get it on Google Play"
 * that leads to a closed test is a dead end. The footer shows only a release
 * version (`v2.9.1`); a staging build's `sha-…` tag is jargon there and is
 * shown under Help & about only.
 */
export function AboutLinks({ variant }: { variant: 'footer' | 'settings' }) {
  const { t } = useTranslation('common');
  const { current, outdated, repoUrl } = useVersionInfo();
  const version = aboutVersion(current, variant);
  const source = repoUrl ?? 'https://github.com/schaurian/schautrack';
  const link = 'inline-flex min-h-11 items-center text-muted-foreground underline-offset-4 transition-colors hover:text-foreground hover:underline lg:min-h-0';

  const items = (
    <>
      <a href={source} target="_blank" rel="noopener noreferrer" className={link} title={outdated ? t('footer.updateAvailable') : undefined}>
        {t('about.source')}
      </a>
      <a href={PRIVACY_POLICY_URL} target="_blank" rel="noopener noreferrer" className={link}>
        {t('about.privacy')}
      </a>
      {version && (
        <span className={cn('text-xs tabular-nums', outdated ? 'text-destructive' : 'text-muted-foreground')}>
          {t('about.version', { version })}
        </span>
      )}
    </>
  );

  if (variant === 'settings') {
    return <div className="flex flex-col items-start gap-1 text-sm lg:gap-2">{items}</div>;
  }
  return (
    <footer className="mt-auto border-t px-4 py-6">
      <div className="mx-auto flex max-w-5xl flex-col items-center gap-2">
        <p className="text-sm font-medium">{t('footer.tagline')}</p>
        <nav aria-label={t('about.title')} className="flex flex-wrap items-center justify-center gap-x-4 gap-y-1 text-sm">
          {items}
        </nav>
      </div>
    </footer>
  );
}

export default AboutLinks;
