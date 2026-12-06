import { useTranslation } from 'react-i18next';
import { Link } from 'react-router';
import { useVersionInfo } from '@/hooks/useVersionInfo';
import { cn } from '@/lib/utils';

const PLAY_URL = 'https://play.google.com/store/apps/details?id=to.schauer.schautrack';

/**
 * Legal links, version, source code and the Play Store, in one place: the guest
 * footer and Settings → Help & about. The authenticated shell has no footer.
 */
export function AboutLinks({ variant }: { variant: 'footer' | 'settings' }) {
  const { t } = useTranslation('common');
  const { current, outdated, repoUrl } = useVersionInfo();
  const version = current ? (current.startsWith('staging') || current === 'dev' ? current : `v${current}`) : null;
  const source = repoUrl ?? 'https://github.com/schaurian/schautrack';
  const link = 'inline-flex min-h-11 items-center text-muted-foreground underline-offset-4 transition-colors hover:text-foreground hover:underline lg:min-h-0';

  const items = (
    <>
      <Link to="/privacy" className={link}>{t('footer.privacy')}</Link>
      <Link to="/terms" className={link}>{t('footer.terms')}</Link>
      <Link to="/imprint" className={link}>{t('footer.imprint')}</Link>
      <a href={source} target="_blank" rel="noopener noreferrer" className={link} title={outdated ? t('footer.updateAvailable') : undefined}>
        {t('about.source')}
      </a>
      <a href={PLAY_URL} target="_blank" rel="noopener noreferrer" className={link}>
        {t('about.googlePlay')}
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
