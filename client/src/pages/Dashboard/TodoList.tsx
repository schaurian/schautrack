import { useState, useEffect, useMemo } from 'react';
import { useTranslation } from 'react-i18next';
import type { TFunction } from 'i18next';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { getTodos, getTodosDay, toggleTodo, createTodo, updateTodo, deleteTodo } from '@/api/todos';
import { useToastStore } from '@/stores/toastStore';
import { Check, ListChecks, Plus } from 'lucide-react';
import { Checkbox as CheckboxPrimitive } from 'radix-ui';
import { ResponsiveDialog } from '@/components/app/ResponsiveDialog';
import { LoadingButton } from '@/components/app/LoadingButton';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { RadioGroup, RadioGroupItem } from '@/components/ui/radio-group';
import { TimePicker } from '@/components/ui/TimePicker';
import { cn } from '@/lib/utils';
import type { Todo, TodoDay } from '@/types';

const DAY_KEYS = ['mon', 'tue', 'wed', 'thu', 'fri', 'sat', 'sun'] as const;

// `t` arrives as a parameter, so static extraction cannot see that it is bound
// to the `dashboard` namespace — the explicit `dashboard:` prefix keeps
// `npm run i18n:extract` from filing these under the default `common` catalog.
function getDayLabels(t: TFunction): string[] {
  return DAY_KEYS.map((k) => t(`dashboard:todos.days.${k}`));
}

function TimeInput({ value, onChange, onClear }: { value: string; onChange: (v: string) => void; onClear: () => void }) {
  const { t } = useTranslation('dashboard');

  return (
    <span className="flex items-center gap-2">
      <TimePicker value={value} onChange={onChange} onClear={onClear} label={t('todos.timeOfDayAriaLabel')} />
      {value && (
        <Button type="button" size="sm" variant="ghost" onClick={onClear}>{t('todos.clearButton')}</Button>
      )}
    </span>
  );
}

interface Props {
  date: string;
  userId: number;
  canEdit: boolean;
  timezone: string;
}

type TodoState = 'completed' | 'overdue' | 'upcoming';

function getTodayStr(timezone: string): string {
  return new Date().toLocaleDateString('en-CA', { timeZone: timezone });
}

function getCurrentTime(timezone: string): string {
  return new Date().toLocaleTimeString('en-GB', { timeZone: timezone, hour: '2-digit', minute: '2-digit', hour12: false });
}

function getTodoState(todo: TodoDay, viewDate: string, todayStr: string, currentTime: string): TodoState {
  if (todo.completed) return 'completed';
  if (viewDate < todayStr) return 'overdue';
  if (viewDate > todayStr) return 'upcoming';
  // Viewing today
  if (!todo.time_of_day) return 'overdue';
  return todo.time_of_day <= currentTime ? 'overdue' : 'upcoming';
}

function getMissedLabel(missedSince: string | undefined, viewDate: string, t: TFunction): string | null {
  if (!missedSince) return null;
  const missed = new Date(missedSince + 'T12:00:00');
  const view = new Date(viewDate + 'T12:00:00');
  const diffDays = Math.round((view.getTime() - missed.getTime()) / 86400000);
  if (diffDays <= 0) return null;
  if (diffDays === 1) return t('todos.missedYesterday');
  return t('todos.missedDaysAgo', { count: diffDays });
}

function ScheduleEditor({ schedule, onChange }: { schedule: Todo['schedule']; onChange: (s: Todo['schedule']) => void }) {
  const { t } = useTranslation('dashboard');
  const dayLabels = getDayLabels(t);
  const isDaily = schedule.type === 'daily';
  const days = schedule.type === 'weekdays' ? schedule.days : [];

  return (
    <div className="flex flex-col gap-3">
      <RadioGroup
        value={isDaily ? 'daily' : 'weekdays'}
        onValueChange={(v) => onChange(v === 'daily' ? { type: 'daily' } : { type: 'weekdays', days: days.length > 0 ? days : [1, 2, 3, 4, 5] })}
        className="flex flex-wrap gap-x-5 gap-y-1"
      >
        {(['daily', 'weekdays'] as const).map((v) => (
          <Label key={v} className="flex min-h-11 cursor-pointer items-center gap-2 font-normal lg:min-h-8">
            <RadioGroupItem value={v} />
            {v === 'daily' ? t('todos.dailyOption') : t('todos.specificDaysOption')}
          </Label>
        ))}
      </RadioGroup>
      {!isDaily && (
        <div className="flex flex-wrap gap-1" role="group" aria-label={t('todos.specificDaysOption')}>
          {dayLabels.map((label, i) => {
            const day = i + 1;
            const active = days.includes(day);
            return (
              <Button
                key={day}
                type="button"
                size="sm"
                variant={active ? 'default' : 'outline'}
                aria-pressed={active}
                className="min-w-11"
                onClick={() => {
                  const next = active ? days.filter((d) => d !== day) : [...days, day].sort();
                  if (next.length > 0) onChange({ type: 'weekdays', days: next });
                }}
              >
                {label}
              </Button>
            );
          })}
        </div>
      )}
    </div>
  );
}

function formatSchedule(schedule: Todo['schedule'], t: TFunction) {
  if (schedule.type === 'daily') return t('todos.dailyOption');
  const dayLabels = getDayLabels(t);
  return schedule.days.map((d) => dayLabels[d - 1]).join(', ');
}

export default function TodoList({ date, userId, canEdit, timezone }: Props) {
  const { t } = useTranslation('dashboard');
  const queryClient = useQueryClient();
  const [managing, setManaging] = useState(false);
  const [addOnOpen, setAddOnOpen] = useState(false);
  const [tick, setTick] = useState(0);

  // eslint-disable-next-line react-hooks/exhaustive-deps -- `tick` is deliberately extra: it forces the per-minute recompute driven by the interval below
  const todayStr = useMemo(() => getTodayStr(timezone), [timezone, tick]);
  // eslint-disable-next-line react-hooks/exhaustive-deps -- same: `tick` drives the per-minute recompute
  const currentTime = useMemo(() => getCurrentTime(timezone), [timezone, tick]);
  const isToday = date === todayStr;

  // Re-render every 60s when viewing today so overdue/upcoming flips as time passes
  useEffect(() => {
    if (!isToday) return;
    const interval = setInterval(() => setTick((t) => t + 1), 60_000);
    return () => clearInterval(interval);
  }, [isToday]);

  const { data } = useQuery({
    queryKey: ['todos-day', userId, date],
    queryFn: () => getTodosDay(date, userId),
    enabled: !!date && !!userId,
  });

  if (!data?.enabled) return null;

  const handleToggle = async (todo: TodoDay) => {
    if (!canEdit) return;
    queryClient.setQueryData(
      ['todos-day', userId, date],
      (old: typeof data | undefined) => {
        if (!old) return old;
        return {
          ...old,
          todos: old.todos.map((a: TodoDay) =>
            a.id === todo.id ? { ...a, completed: !a.completed, missed_since: undefined, streak: a.completed ? Math.max(0, a.streak - 1) : a.streak + 1 } : a
          ),
        };
      }
    );
    try {
      await toggleTodo(todo.id, date);
      queryClient.invalidateQueries({ queryKey: ['todos-day', userId, date] });
    } catch {
      queryClient.invalidateQueries({ queryKey: ['todos-day', userId, date] });
    }
  };

  const completed = data.todos.filter((a) => a.completed).length;
  const total = data.todos.length;
  const openManager = (add: boolean) => {
    setAddOnOpen(add);
    setManaging(true);
  };

  return (
    <section aria-labelledby="todos-heading" className="rounded-xl border bg-card p-4 text-card-foreground lg:p-6">
      <div className="flex items-center justify-between gap-2">
        <div className="flex items-baseline gap-2">
          <h2 id="todos-heading" className="text-base font-semibold">{t('todos.sectionTitle')}</h2>
          {total > 0 && <span className="text-sm text-muted-foreground tabular-nums">{t('todos.progressCount', { completed, total })}</span>}
        </div>
        {canEdit && (
          <Button variant="ghost" size="sm" className="-mr-2" onClick={() => openManager(false)}>
            <ListChecks aria-hidden="true" />
            {t('dayCards.manageTodos')}
          </Button>
        )}
      </div>

      {data.todos.length > 0 ? (
        <ul className="mt-2 divide-y">
          {data.todos.map((todo) => {
            const state = getTodoState(todo, date, todayStr, currentTime);
            const missedLabel = getMissedLabel(todo.missed_since, date, t);
            return (
              <li key={todo.id} className="flex min-h-11 items-center gap-3 py-1" data-state={state}>
                {/* overflow-wrap:anywhere: a pasted URL is one unbroken word and
                    used to run over the time and the checkbox. */}
                <div className="min-w-0 flex-1 [overflow-wrap:anywhere]">
                  <span
                    className={cn(
                      'text-base',
                      state === 'completed' && 'text-muted-foreground line-through',
                      state === 'overdue' && 'font-medium',
                      state === 'upcoming' && 'text-muted-foreground',
                    )}
                  >
                    {todo.name}
                  </span>
                  {missedLabel && (
                    <Badge variant="outline" className="ml-2 align-middle">{missedLabel}</Badge>
                  )}
                </div>
                <div className="flex shrink-0 items-center gap-2">
                  {todo.time_of_day && <span className="text-sm text-muted-foreground tabular-nums">{todo.time_of_day}</span>}
                  {todo.streak > 1 && <Badge variant="secondary">{t('todos.streakDays', { count: todo.streak })}</Badge>}
                  {/* 44x44 hit area (36px at lg) around the 20px box; the
                      negative margins keep the row height unchanged. */}
                  <CheckboxPrimitive.Root
                    checked={todo.completed}
                    onCheckedChange={() => handleToggle(todo)}
                    disabled={!canEdit}
                    aria-label={todo.completed ? t('todos.uncheckAriaLabel', { name: todo.name }) : t('todos.checkAriaLabel', { name: todo.name })}
                    className="group/check -my-1 -mr-3 grid size-11 shrink-0 place-items-center rounded-md outline-none focus-visible:ring-[3px] focus-visible:ring-ring/50 disabled:cursor-default lg:-mr-2 lg:size-9"
                  >
                    <span
                      aria-hidden="true"
                      className="grid size-5 place-items-center rounded-[4px] border border-control-border transition-colors group-hover/check:border-foreground group-data-[state=checked]/check:border-primary group-data-[state=checked]/check:bg-primary group-data-[state=checked]/check:text-primary-foreground"
                    >
                      <CheckboxPrimitive.Indicator>
                        <Check className="size-3.5" />
                      </CheckboxPrimitive.Indicator>
                    </span>
                  </CheckboxPrimitive.Root>
                </div>
              </li>
            );
          })}
        </ul>
      ) : canEdit ? (
        <div className="mt-2 flex justify-end">
          <Button variant="outline" onClick={() => openManager(true)}>
            <Plus aria-hidden="true" />
            {t('todos.addTodoButton')}
          </Button>
        </div>
      ) : null}

      {canEdit && (
        <ResponsiveDialog
          open={managing}
          onOpenChange={setManaging}
          title={t('dayCards.manageTodos')}
          footer={
            <Button type="button" variant="outline" onClick={() => setManaging(false)}>
              {t('todos.doneButton')}
            </Button>
          }
        >
          {managing && <TodoManager initialAdd={addOnOpen} onAddShown={() => setAddOnOpen(false)} />}
        </ResponsiveDialog>
      )}
    </section>
  );
}

function TodoManager({ initialAdd, onAddShown }: { initialAdd?: boolean; onAddShown?: () => void }) {
  const { t } = useTranslation('dashboard');
  const queryClient = useQueryClient();
  const addToast = useToastStore((s) => s.addToast);
  const { data } = useQuery({ queryKey: ['todos'], queryFn: getTodos });

  const [newName, setNewName] = useState('');
  const [newSchedule, setNewSchedule] = useState<Todo['schedule']>({ type: 'daily' });
  const [newTime, setNewTime] = useState('');
  const [creating, setCreating] = useState(false);
  const [showAddForm, setShowAddForm] = useState(!!initialAdd);

  useEffect(() => {
    if (initialAdd) onAddShown?.();
  }, [initialAdd, onAddShown]);
  const [editingId, setEditingId] = useState<number | null>(null);
  const [editName, setEditName] = useState('');
  const [editSchedule, setEditSchedule] = useState<Todo['schedule']>({ type: 'daily' });
  const [editTime, setEditTime] = useState('');
  const [saving, setSaving] = useState(false);

  const refresh = () => {
    queryClient.invalidateQueries({ queryKey: ['todos'] });
    queryClient.invalidateQueries({ queryKey: ['todos-day'] });
  };

  const handleCreate = async (e: React.SubmitEvent) => {
    e.preventDefault();
    if (!newName.trim()) return;
    setCreating(true);
    try {
      await createTodo({ name: newName.trim(), schedule: newSchedule, time_of_day: newTime || null });
      setNewName('');
      setNewSchedule({ type: 'daily' });
      setNewTime('');
      setShowAddForm(false);
      refresh();
    } catch (err) {
      addToast('error', err instanceof Error ? err.message : t('todos.toastCreateFailed'));
    }
    setCreating(false);
  };

  const startEdit = (todo: Todo) => {
    setEditingId(todo.id);
    setEditName(todo.name);
    setEditSchedule(todo.schedule);
    setEditTime(todo.time_of_day || '');
  };

  const handleUpdate = async (id: number) => {
    if (!editName.trim()) return;
    setSaving(true);
    try {
      await updateTodo(id, { name: editName.trim(), schedule: editSchedule, time_of_day: editTime || null });
      setEditingId(null);
      refresh();
    } catch (err) {
      addToast('error', err instanceof Error ? err.message : t('todos.toastUpdateFailed'));
    }
    setSaving(false);
  };

  const handleDelete = async (id: number) => {
    try {
      await deleteTodo(id);
      refresh();
    } catch (err) {
      addToast('error', err instanceof Error ? err.message : t('todos.toastDeleteFailed'));
    }
  };

  const todos = data?.todos || [];

  return (
    <div className="flex flex-col gap-3">
      {todos.length > 0 && (
        <ul className="divide-y rounded-lg border">
          {todos.map((todo) => (
            <li key={todo.id}>
              {editingId === todo.id ? (
                <div className="flex flex-col gap-3 bg-muted p-3">
                  <Input value={editName} onChange={(e) => setEditName(e.target.value)} maxLength={100} autoFocus aria-label={t('todos.namePlaceholder')} />
                  <ScheduleEditor schedule={editSchedule} onChange={setEditSchedule} />
                  <TimeInput value={editTime} onChange={setEditTime} onClear={() => setEditTime('')} />
                  <div className="flex justify-end gap-2">
                    <Button type="button" size="sm" variant="ghost" onClick={() => setEditingId(null)}>{t('todos.cancelButton')}</Button>
                    <LoadingButton type="button" size="sm" onClick={() => handleUpdate(todo.id)} loading={saving}>{t('todos.saveButton')}</LoadingButton>
                  </div>
                </div>
              ) : (
                <div className="flex items-center gap-3 px-3 py-2">
                  <div className="min-w-0 flex-1">
                    <div className="truncate text-base">{todo.name}</div>
                    <div className="text-sm text-muted-foreground">
                      {todo.time_of_day && <span>{todo.time_of_day} &middot; </span>}
                      {formatSchedule(todo.schedule, t)}
                    </div>
                  </div>
                  <div className="flex shrink-0 gap-1">
                    <Button type="button" size="sm" variant="outline" onClick={() => startEdit(todo)}>{t('todos.editButton')}</Button>
                    <Button type="button" size="sm" variant="ghost" className="text-destructive hover:text-destructive" onClick={() => handleDelete(todo.id)}>{t('todos.removeButton')}</Button>
                  </div>
                </div>
              )}
            </li>
          ))}
        </ul>
      )}

      {showAddForm ? (
        <form onSubmit={handleCreate} className="flex flex-col gap-3 rounded-lg border p-3">
          <Input value={newName} onChange={(e) => setNewName(e.target.value)} placeholder={t('todos.namePlaceholder')} maxLength={100} autoFocus data-autofocus="" />
          <ScheduleEditor schedule={newSchedule} onChange={setNewSchedule} />
          <TimeInput value={newTime} onChange={setNewTime} onClear={() => setNewTime('')} />
          <div className="flex justify-end gap-2">
            <Button type="button" size="sm" variant="ghost" onClick={() => { setShowAddForm(false); setNewName(''); setNewTime(''); setNewSchedule({ type: 'daily' }); }}>{t('todos.cancelButton')}</Button>
            <LoadingButton type="submit" size="sm" disabled={!newName.trim()} loading={creating}>{t('todos.addButton')}</LoadingButton>
          </div>
        </form>
      ) : (
        <Button type="button" variant="outline" className="self-start" onClick={() => setShowAddForm(true)}>
          <Plus aria-hidden="true" />
          {t('todos.addTodoManagerButton')}
        </Button>
      )}
    </div>
  );
}
