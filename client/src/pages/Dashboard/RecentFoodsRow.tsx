import { useTranslation } from 'react-i18next';
import { useQuery } from '@tanstack/react-query';
import { History } from 'lucide-react';
import { getRecentFoods, type RecentFood } from '@/api/entries';
import { MACRO_LABELS } from '@/lib/macros';
import { cn } from '@/lib/utils';
import { useCopyEntries } from './useCopyEntries';

interface Props {
  /** The day the form logs to: a tap logs the food there too. */
  selectedDate: string;
  /** Called after a tap logged the food (the add sheet closes itself). */
  onTracked?: () => void;
}

/** How many recent foods the row offers. The server ranks them. */
export const RECENT_CHIPS = 8;

/**
 * Recent foods: what you logged in the last 30 days, most often first, one
 * tap to log it again. A tap copies the latest entry with those values on the
 * server, so the new entry matches it exactly (hidden macros included) and
 * follows the same auto-calc rule as any other new entry.
 */
export default function RecentFoodsRow({ selectedDate, onTracked }: Props) {
  const { t } = useTranslation('dashboard');
  const { copy, copying } = useCopyEntries();
  const { data } = useQuery({ queryKey: ['recent-foods'], queryFn: getRecentFoods });
  const foods = (data?.recent ?? []).slice(0, RECENT_CHIPS);
  if (foods.length === 0) return null;

  const log = async (food: RecentFood) => {
    const date = await copy({ entry_ids: [food.entry_id], target_date: selectedDate }, food.name);
    if (date) onTracked?.();
  };

  return (
    <section data-testid="recent-foods-row" aria-labelledby="recent-foods-row-title" className="flex flex-col gap-2">
      <h3 id="recent-foods-row-title" className="flex items-center gap-1.5 text-sm font-medium text-muted-foreground">
        <History aria-hidden="true" className="size-4" />
        {t('recentFoods.title')}
      </h3>
      <ul className="flex flex-wrap gap-2">
        {foods.map((food) => (
          <li key={food.entry_id}>
            <button
              type="button"
              data-testid="recent-food-chip"
              disabled={copying}
              onClick={() => void log(food)}
              title={recentTooltip(food, t('recentFoods.chipHint', { count: food.count }))}
              className={cn(
                'inline-flex min-h-11 items-center gap-1.5 rounded-full border bg-background px-4 text-sm lg:min-h-9',
                'cursor-pointer transition-colors outline-none hover:bg-accent focus-visible:ring-[3px] focus-visible:ring-ring/50',
                'disabled:cursor-not-allowed disabled:opacity-50',
              )}
            >
              <span className="font-medium">{food.name}</span>
              {/* The name is the chip's accessible name; the kcal is in the visible text too. */}
              <span className="text-xs tabular-nums text-muted-foreground">{t('savedFoods.chipKcal', { value: food.calories })}</span>
            </button>
          </li>
        ))}
      </ul>
    </section>
  );
}

function recentTooltip(food: RecentFood, hint: string): string {
  const parts = [`${food.calories} kcal`];
  for (const key of ['protein', 'carbs', 'fat', 'fiber', 'sugar'] as const) {
    const v = food.macros[`${key}_g`];
    if (v != null) parts.push(`${v}g ${MACRO_LABELS[key].label}`);
  }
  return `${food.name} · ${parts.join(' · ')} · ${hint}`;
}
