import { useTranslation } from 'react-i18next';
import { Link } from 'react-router';
import { Button } from '@/components/ui/button';
import { Logo } from '@/components/app/Logo';

// Guest-only top bar. The authenticated shell (Sidebar + BottomNav in Layout)
// has its own navigation.
export default function Header() {
  const { t } = useTranslation('common');

  return (
    <header className="sticky top-0 z-40 border-b bg-background/95 pt-[env(safe-area-inset-top)] backdrop-blur">
      <div className="mx-auto flex h-14 max-w-5xl items-center justify-between gap-3 px-4 lg:px-8">
        <Link to="/" className="flex items-center gap-2">
          <Logo className="size-7" />
          <span className="text-base font-semibold tracking-tight">{t('app.name')}</span>
        </Link>
        <nav className="flex items-center gap-1">
          <Button asChild variant="ghost">
            <Link to="/login">{t('nav.login')}</Link>
          </Button>
          <Button asChild>
            <Link to="/register">{t('nav.register')}</Link>
          </Button>
        </nav>
      </div>
    </header>
  );
}
