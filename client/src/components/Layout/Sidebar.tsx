import { useTranslation } from 'react-i18next';
import { Link, NavLink } from 'react-router';
import { Shield } from 'lucide-react';
import { useAuthStore } from '@/stores/authStore';
import { Badge } from '@/components/ui/badge';
import { Separator } from '@/components/ui/separator';
import { Logo } from '@/components/app/Logo';
import { cn } from '@/lib/utils';
import { useNavItems } from './useNavItems';

/** Desktop (lg+) navigation: logo, the four destinations, and Admin apart at the bottom. */
export default function Sidebar() {
  const { t } = useTranslation('common');
  const isAdmin = useAuthStore((s) => s.isAdmin);
  const items = useNavItems();

  const navItem = ({ isActive }: { isActive: boolean }) =>
    cn(
      'flex h-9 items-center gap-3 rounded-md px-3 text-sm transition-colors',
      isActive
        ? 'bg-sidebar-accent font-medium text-sidebar-accent-foreground'
        : 'text-muted-foreground hover:bg-sidebar-accent hover:text-sidebar-accent-foreground',
    );

  return (
    <aside className="fixed inset-y-0 left-0 z-40 hidden w-60 flex-col border-r border-sidebar-border bg-sidebar p-4 text-sidebar-foreground lg:flex">
      <Link to="/dashboard" className="mb-6 flex items-center gap-2.5 px-2">
        <Logo className="size-7" />
        <span className="text-base font-semibold tracking-tight">{t('app.name')}</span>
      </Link>

      <nav aria-label={t('nav.main')} className="flex flex-col gap-1">
        {items.map(({ to, label, icon: Icon, badge }) => (
          <NavLink key={to} to={to} className={navItem}>
            <Icon className="size-4" aria-hidden="true" />
            <span className="flex-1">{label}</span>
            {badge > 0 && (
              <Badge variant="secondary" className="tabular-nums">
                <span aria-hidden="true">{badge}</span>
                <span className="sr-only">{t('nav.pendingLinkRequests', { n: badge })}</span>
              </Badge>
            )}
          </NavLink>
        ))}
      </nav>

      {isAdmin && (
        <div className="mt-auto flex flex-col gap-3">
          <Separator />
          <NavLink to="/admin" className={navItem}>
            <Shield className="size-4" aria-hidden="true" />
            {t('nav.admin')}
          </NavLink>
        </div>
      )}
    </aside>
  );
}
