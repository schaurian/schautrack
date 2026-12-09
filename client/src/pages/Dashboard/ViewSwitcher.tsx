import { useTranslation } from 'react-i18next';
import type { SharedView } from '@/types';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { viewLabel } from './viewLabel';

interface Props {
  sharedViews: SharedView[];
  selfId: number;
  userId: number;
  isSelf: boolean;
  setUser: (id: number) => void;
}

/**
 * Whose day the dashboard shows: you, or someone who shares theirs with you.
 * Rendered only when such a link exists. A friend's day is read-only, said in
 * a badge, with a one-tap way back.
 */
export default function ViewSwitcher({ sharedViews, selfId, userId, isSelf, setUser }: Props) {
  const { t } = useTranslation('dashboard');
  const others = sharedViews.filter((v) => !v.isSelf && v.userId !== selfId);
  if (others.length === 0) return null;

  // One row that never wraps: the picker gives up width (its name ends in an
  // ellipsis) before "Read-only" or "Back to me" drop to a line of their own.
  return (
    <div className="flex min-w-0 max-w-full items-center gap-2" data-testid="view-switcher-row">
      <Select value={String(userId)} onValueChange={(v) => setUser(Number(v))}>
        <SelectTrigger
          className="w-auto min-w-0 max-w-56 shrink lg:max-w-80 *:data-[slot=select-value]:block *:data-[slot=select-value]:min-w-0 *:data-[slot=select-value]:truncate"
          aria-label={t('viewSwitcher.label')}
          data-testid="view-switcher"
        >
          <SelectValue />
        </SelectTrigger>
        <SelectContent>
          <SelectItem value={String(selfId)}>{t('viewSwitcher.you')}</SelectItem>
          {others.map((v) => (
            <SelectItem key={v.userId} value={String(v.userId)} title={v.email}>
              {viewLabel(v, t)}
            </SelectItem>
          ))}
        </SelectContent>
      </Select>
      {!isSelf && (
        <>
          <Badge variant="outline" className="shrink-0">{t('viewSwitcher.readOnly')}</Badge>
          <Button variant="outline" size="sm" className="shrink-0" onClick={() => setUser(selfId)}>
            {t('viewSwitcher.backToMe')}
          </Button>
        </>
      )}
    </div>
  );
}
