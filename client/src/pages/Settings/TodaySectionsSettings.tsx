import { useEffect, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { ArrowDown, ArrowUp, RotateCcw } from 'lucide-react';
import { saveTodaySections } from '@/api/settings';
import type { User } from '@/types';
import { useToastStore } from '@/stores/toastStore';
import { Button } from '@/components/ui/button';
import { Switch } from '@/components/ui/switch';
import { Label } from '@/components/ui/label';
import {
  DEFAULT_TODAY_SECTIONS,
  moveTodaySection,
  resolveTodaySections,
  type TodaySectionId,
  type TodaySectionSetting,
} from '@/pages/Dashboard/todaySections';
import { SettingsCard } from './SettingsSection';

interface Props {
  user: User;
  onSave: () => void;
}

const same = (a: readonly TodaySectionSetting[], b: readonly TodaySectionSetting[]) =>
  a.length === b.length && a.every((s, i) => s.id === b[i].id && s.visible === b[i].visible);

/**
 * Settings -> Today page: the Today sections in order, each with a switch
 * (Entries has none: it is how food gets logged) and Move up / Move down
 * buttons, so the order can be changed with a keyboard or a screen reader.
 * Every change saves at once; the todos and notes switches here are the same
 * setting as the Todos / Daily notes switches above.
 */
export default function TodaySectionsSettings({ user, onSave }: Props) {
  const { t } = useTranslation('settings');
  const addToast = useToastStore((s) => s.addToast);
  const server = resolveTodaySections(user.todaySections);
  const [list, setList] = useState<TodaySectionSetting[]>(server);
  const [announce, setAnnounce] = useState('');
  const pending = useRef(0);
  const queue = useRef<Promise<unknown>>(Promise.resolve());
  const buttons = useRef(new Map<string, HTMLButtonElement | null>());
  const [focusAfter, setFocusAfter] = useState<{ id: TodaySectionId; dir: 'up' | 'down' } | null>(null);

  // A newer server value (another tab, the Todos switch above) replaces the
  // list, unless a save of ours is still on its way.
  const serverKey = JSON.stringify(server);
  useEffect(() => {
    if (pending.current === 0) setList(resolveTodaySections(JSON.parse(serverKey) as TodaySectionSetting[]));
  }, [serverKey]);

  // Keep focus on the moved row's button; at the top or bottom it is
  // disabled, so the other direction takes it.
  useEffect(() => {
    if (!focusAfter) return;
    const index = list.findIndex((s) => s.id === focusAfter.id);
    const atEdge = focusAfter.dir === 'up' ? index === 0 : index === list.length - 1;
    const dir = atEdge ? (focusAfter.dir === 'up' ? 'down' : 'up') : focusAfter.dir;
    buttons.current.get(`${focusAfter.id}:${dir}`)?.focus();
    setFocusAfter(null);
  }, [focusAfter, list]);

  const names: Record<TodaySectionId, string> = {
    nutrition: t('todaySections.names.nutrition'),
    entries: t('todaySections.names.entries'),
    todos: t('todaySections.names.todos'),
    weight: t('todaySections.names.weight'),
    notes: t('todaySections.names.notes'),
    timeline: t('todaySections.names.timeline'),
  };
  const label = (id: TodaySectionId) => names[id];

  const save = (next: TodaySectionSetting[] | null, before: TodaySectionSetting[]) => {
    pending.current += 1;
    queue.current = queue.current
      .then(() => saveTodaySections(next))
      .then((res) => {
        pending.current -= 1;
        if (pending.current === 0 && res?.todaySections) setList(resolveTodaySections(res.todaySections));
        onSave();
      })
      .catch(() => {
        pending.current -= 1;
        setList(before);
        addToast('error', t('todaySections.saveFailed'));
        onSave();
      });
  };

  const change = (next: TodaySectionSetting[]) => {
    if (same(next, list)) return;
    const before = list;
    setList(next);
    save(next, before);
  };

  const move = (index: number, delta: -1 | 1) => {
    const next = moveTodaySection(list, index, delta);
    if (next === list) return;
    const id = list[index].id;
    setFocusAfter({ id, dir: delta < 0 ? 'up' : 'down' });
    setAnnounce(t('todaySections.moved', { name: label(id), position: index + delta + 1, total: list.length }));
    change(next);
  };

  const reset = () => {
    const before = list;
    // What the server will answer: the default order, todos and notes as they are.
    const flag = (id: TodaySectionId) => list.find((s) => s.id === id)?.visible ?? true;
    const next = DEFAULT_TODAY_SECTIONS.map((id) => ({ id, visible: id === 'todos' || id === 'notes' ? flag(id) : true }));
    setList(next);
    setAnnounce(t('todaySections.resetDone'));
    save(null, before);
  };

  const isDefault = same(
    list,
    DEFAULT_TODAY_SECTIONS.map((id) => ({ id, visible: id === 'todos' || id === 'notes' ? (list.find((s) => s.id === id)?.visible ?? true) : true })),
  );

  return (
    <SettingsCard
      title={t('todaySections.heading')}
      description={t('todaySections.description')}
      data-testid="today-sections-card"
      action={
        <Button variant="outline" size="sm" onClick={reset} disabled={isDefault} data-testid="today-sections-reset">
          <RotateCcw aria-hidden="true" />
          {t('todaySections.reset')}
        </Button>
      }
    >
      <ol className="flex flex-col divide-y" aria-label={t('todaySections.heading')} data-testid="today-sections-list">
        {list.map((s, i) => {
          const name = label(s.id);
          const switchId = `today-section-${s.id}`;
          return (
            <li key={s.id} className="flex items-center gap-2 py-2 first:pt-0 last:pb-0" data-testid="today-section-row" data-section={s.id} data-visible={s.visible}>
              {s.id === 'entries' ? (
                <div className="flex min-h-11 flex-1 flex-col justify-center gap-0.5 py-1">
                  <span className="text-base font-medium lg:text-sm">{name}</span>
                  <span className="text-sm text-muted-foreground">{t('todaySections.alwaysShown')}</span>
                </div>
              ) : (
                <>
                  <Label htmlFor={switchId} className="flex min-h-11 flex-1 cursor-pointer items-center py-1 text-base font-medium lg:text-sm">
                    {name}
                  </Label>
                  <Switch
                    id={switchId}
                    checked={s.visible}
                    aria-label={t('todaySections.show', { name })}
                    onCheckedChange={(on) => change(list.map((x) => (x.id === s.id ? { ...x, visible: on } : x)))}
                    data-testid={`today-section-switch-${s.id}`}
                  />
                </>
              )}
              <Button
                ref={(el) => { buttons.current.set(`${s.id}:up`, el); }}
                variant="ghost"
                size="icon"
                aria-label={t('todaySections.moveUp', { name })}
                disabled={i === 0}
                onClick={() => move(i, -1)}
                data-testid={`today-section-up-${s.id}`}
              >
                <ArrowUp aria-hidden="true" />
              </Button>
              <Button
                ref={(el) => { buttons.current.set(`${s.id}:down`, el); }}
                variant="ghost"
                size="icon"
                aria-label={t('todaySections.moveDown', { name })}
                disabled={i === list.length - 1}
                onClick={() => move(i, 1)}
                data-testid={`today-section-down-${s.id}`}
              >
                <ArrowDown aria-hidden="true" />
              </Button>
            </li>
          );
        })}
      </ol>
      <p className="sr-only" aria-live="polite" data-testid="today-sections-status">{announce}</p>
    </SettingsCard>
  );
}
