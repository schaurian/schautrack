import { useTranslation } from 'react-i18next';
import { CalendarDays, Settings, Target, User, type LucideIcon } from 'lucide-react';
import { useAuthStore } from '@/stores/authStore';

export interface NavItem {
  to: string;
  label: string;
  icon: LucideIcon;
  badge: number;
}

/**
 * The four destinations, in the same order everywhere: Today, Plan, Settings,
 * Account. Admin is never one of them (Sidebar shows it apart; on phones it is
 * a row in Account).
 */
export function useNavItems(): NavItem[] {
  const { t } = useTranslation('common');
  const pendingLinkRequests = useAuthStore((s) => s.pendingLinkRequests);
  return [
    { to: '/dashboard', label: t('nav.today'), icon: CalendarDays, badge: 0 },
    { to: '/plan', label: t('nav.plan'), icon: Target, badge: 0 },
    { to: '/settings', label: t('nav.settings'), icon: Settings, badge: pendingLinkRequests },
    { to: '/account', label: t('nav.account'), icon: User, badge: 0 },
  ];
}
