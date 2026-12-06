import { useTranslation } from 'react-i18next';
import { NavLink } from 'react-router';
import { cn } from '@/lib/utils';
import { useNavItems } from './useNavItems';

/** Phone tab bar (below lg): Today, Plan, Settings, Account. Never Admin. */
export default function BottomNav() {
  const { t } = useTranslation('common');
  const items = useNavItems();

  return (
    <nav
      aria-label={t('nav.main')}
      data-testid="bottom-nav"
      className="fixed inset-x-0 bottom-0 z-50 flex border-t bg-background/95 pb-[env(safe-area-inset-bottom)] backdrop-blur lg:hidden"
    >
      {items.map(({ to, label, icon: Icon, badge }) => (
        <NavLink
          key={to}
          to={to}
          className={({ isActive }) =>
            cn(
              'relative flex min-h-14 flex-1 flex-col items-center justify-center gap-1 text-xs transition-colors',
              isActive
                ? 'font-semibold text-foreground before:absolute before:inset-x-6 before:top-0 before:h-0.5 before:bg-foreground'
                : 'text-muted-foreground',
            )
          }
        >
          <Icon className="size-5" aria-hidden="true" />
          {label}
          {badge > 0 && (
            <>
              <span className="absolute top-2 right-[calc(50%-14px)] size-2 rounded-full bg-foreground" aria-hidden="true" />
              <span className="sr-only">{t('nav.pendingLinkRequests', { n: badge })}</span>
            </>
          )}
        </NavLink>
      ))}
    </nav>
  );
}
