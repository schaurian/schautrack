import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useQueryClient } from '@tanstack/react-query';
import { Pencil, Plus } from 'lucide-react';
import type { WeightEntry } from '@/types';
import { upsertWeight, deleteWeight } from '@/api/weight';
import { MAX_BODY_FAT_PCT, parseBodyFatInput } from '@/lib/bodyFat';
import { parseDecimalInput } from '@/lib/decimal';
import { useToastStore } from '@/stores/toastStore';
import { formatDay, formatDecimal } from '@/lib/format';
import { ResponsiveDialog } from '@/components/app/ResponsiveDialog';
import { LoadingButton } from '@/components/app/LoadingButton';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from '@/components/ui/alert-dialog';

interface Props {
  weightEntry: WeightEntry | null;
  lastWeightEntry: WeightEntry | null;
  weightUnit: string;
  canEdit: boolean;
  selectedDate: string;
  bodyFatEnabled?: boolean;
}

export default function WeightRow({ weightEntry, lastWeightEntry, weightUnit, canEdit, selectedDate, bodyFatEnabled = false }: Props) {
  const { t } = useTranslation('dashboard');
  const [open, setOpen] = useState(false);

  const last = !weightEntry ? lastWeightEntry : null;
  if (!weightEntry && !last && !canEdit) return null;

  // On your own row the preference decides. On a linked account's row it does
  // not: they shared their weight and the reading rides along with it, so
  // hiding it because *you* don't track body fat would drop shared data for an
  // unrelated reason.
  const bodyFat = weightEntry?.body_fat ?? null;
  const showBodyFat = canEdit ? bodyFatEnabled && bodyFat != null : bodyFat != null;

  return (
    <section aria-labelledby="weight-heading" className="rounded-xl border bg-card p-4 text-card-foreground lg:p-6">
      <div className="flex items-center justify-between gap-3">
        <div className="min-w-0">
          <h2 id="weight-heading" className="text-base font-semibold">{t('weight.sectionTitle')}</h2>
          {weightEntry ? (
            <p className="mt-1 text-2xl font-semibold tabular-nums" data-testid="weight-value">
              {formatDecimal(weightEntry.weight)}
              <span className="ml-1 text-sm font-normal text-muted-foreground">{weightUnit}</span>
              {showBodyFat && (
                <span className="ml-3 text-base font-normal text-muted-foreground" data-testid="body-fat-value">
                  {/* showBodyFat already proved there is a reading. */}
                  {formatDecimal(Number(bodyFat))}
                  <span className="ml-0.5 text-sm">%</span>
                </span>
              )}
            </p>
          ) : (
            <div className="mt-1 text-sm text-muted-foreground">
              <p>{t('dayCards.weightNone')}</p>
              {last && (
                <p data-testid="weight-last">
                  {t('dayCards.weightLast', { value: `${formatDecimal(last.weight)} ${weightUnit}`, date: formatDay(last.entry_date) })}
                </p>
              )}
            </div>
          )}
        </div>
        {canEdit && (
          <Button variant="outline" size="sm" onClick={() => setOpen(true)}>
            {weightEntry ? <Pencil aria-hidden="true" /> : <Plus aria-hidden="true" />}
            {weightEntry ? t('dayCards.editWeight') : t('dayCards.addWeight')}
          </Button>
        )}
      </div>
      {canEdit && (
        <WeightDialog
          open={open}
          onOpenChange={setOpen}
          weightEntry={weightEntry}
          lastWeightEntry={lastWeightEntry}
          weightUnit={weightUnit}
          selectedDate={selectedDate}
          bodyFatEnabled={bodyFatEnabled}
        />
      )}
    </section>
  );
}

function WeightDialog({ open, onOpenChange, weightEntry, lastWeightEntry, weightUnit, selectedDate, bodyFatEnabled }: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  weightEntry: WeightEntry | null;
  lastWeightEntry: WeightEntry | null;
  weightUnit: string;
  selectedDate: string;
  bodyFatEnabled: boolean;
}) {
  const { t } = useTranslation('dashboard');
  const { t: tc } = useTranslation('common');
  const queryClient = useQueryClient();
  const addToast = useToastStore((s) => s.addToast);
  // Only the selected day's own reading pre-fills the fields, never the last
  // one: Save would otherwise write an old weigh-in to this day.
  const initialWeight = weightEntry ? String(weightEntry.weight) : '';
  const initialBodyFat = weightEntry?.body_fat != null ? String(weightEntry.body_fat) : '';
  const [weight, setWeight] = useState(initialWeight);
  const [bodyFat, setBodyFat] = useState(initialBodyFat);
  const [saving, setSaving] = useState(false);
  const [confirmDelete, setConfirmDelete] = useState(false);

  // Fresh fields each time the dialog opens (the day or the reading may have changed).
  const [openedFor, setOpenedFor] = useState<string | null>(null);
  const key = `${selectedDate}-${weightEntry?.id}-${weightEntry?.weight}-${weightEntry?.body_fat}`;
  if (open && openedFor !== key) {
    setOpenedFor(key);
    setWeight(initialWeight);
    setBodyFat(initialBodyFat);
  }
  if (!open && openedFor !== null) setOpenedFor(null);

  // "80,5" is 80.5 (parseFloat stopped at the comma and saved 80).
  const weightNum = parseDecimalInput(weight);
  const weightValid = weightNum !== null && weightNum > 0;
  // Save goes grey on a typed value it cannot save ("-5", "abc"); say why next
  // to the field instead of leaving a dead button.
  const weightInvalid = weight.trim() !== '' && !weightValid;
  // A body-fat reading belongs to a weight: nothing to attach it to until the
  // day has one, stored or typed.
  const bodyFatUsable = !!weightEntry || weightValid;

  const save = async () => {
    const body: { date: string; weight?: number; body_fat?: number | null } = { date: selectedDate };
    // Send only what changed: re-sending an unchanged (possibly stale) weight
    // would revert a newer one logged elsewhere, and the server keeps whatever
    // the day already has for a field left out.
    if (weight.trim() !== initialWeight) {
      if (weightNum === null || !weightValid) return;
      body.weight = weightNum;
    }
    let bodyFatValue: number | null | undefined;
    if (bodyFatEnabled && bodyFat.trim() !== initialBodyFat && bodyFatUsable) {
      const parsed = parseBodyFatInput(bodyFat);
      if (!parsed.ok) {
        // Rejected here rather than round-tripping to a generic server error;
        // the bound is the same on both sides.
        addToast('error', t('weight.toastBodyFatInvalid', { max: MAX_BODY_FAT_PCT }));
        return;
      }
      bodyFatValue = parsed.value;
      body.body_fat = parsed.value;
    }
    if (body.weight === undefined && body.body_fat === undefined) {
      onOpenChange(false);
      return;
    }
    setSaving(true);
    try {
      await upsertWeight(body);
      queryClient.invalidateQueries({ queryKey: ['weight'] });
      // The dashboard's plan card reads the current weight from the plan.
      queryClient.invalidateQueries({ queryKey: ['plan'] });
      if (body.weight !== undefined) addToast('success', t('weight.toastTracked'));
      else addToast('success', bodyFatValue === null ? t('weight.toastBodyFatCleared') : t('weight.toastBodyFatTracked'));
      onOpenChange(false);
    } catch (err) {
      addToast('error', err instanceof Error ? err.message : body.weight !== undefined ? t('weight.toastSaveFailed') : t('weight.toastBodyFatSaveFailed'));
    }
    setSaving(false);
  };

  const remove = async () => {
    if (!weightEntry) return;
    setSaving(true);
    try {
      await deleteWeight(weightEntry.id);
      queryClient.invalidateQueries({ queryKey: ['weight'] });
      queryClient.invalidateQueries({ queryKey: ['plan'] });
      onOpenChange(false);
    } catch (err) {
      addToast('error', err instanceof Error ? err.message : t('weight.toastDeleteFailed'));
    }
    setSaving(false);
  };

  return (
    <ResponsiveDialog
      open={open}
      onOpenChange={onOpenChange}
      title={weightEntry ? t('dayCards.editWeight') : t('dayCards.addWeight')}
      description={formatDay(selectedDate)}
      // One row of buttons on phones too, like the apps' weight sheet (design review r1 #17).
      footerRow
      footer={
        <>
          {weightEntry && (
            <Button
              type="button"
              variant="ghost"
              className="mr-auto text-destructive hover:text-destructive"
              onClick={() => setConfirmDelete(true)}
              disabled={saving}
              aria-label={t('weight.deleteEntryTitle')}
            >
              {t('weight.deleteButton')}
            </Button>
          )}
          <Button type="button" variant="outline" onClick={() => onOpenChange(false)}>
            {tc('ui.cancel')}
          </Button>
          {/* Nothing to save without a weight, as in the apps (design review r1 #17). */}
          <LoadingButton type="submit" form="weight-form" loading={saving} disabled={!weightValid}>
            {tc('ui.save')}
          </LoadingButton>
        </>
      }
    >
      <form
        id="weight-form"
        className="flex flex-col gap-4 pt-1"
        onSubmit={(e) => {
          e.preventDefault();
          void save();
        }}
      >
        <div className="flex flex-col gap-2">
          <Label htmlFor="weight-input">{t('weight.weightInUnitAriaLabel', { unit: weightUnit })}</Label>
          <Input
            id="weight-input"
            type="text"
            inputMode="decimal"
            data-autofocus=""
            value={weight}
            onChange={(e) => setWeight(e.target.value)}
            placeholder={lastWeightEntry ? String(lastWeightEntry.weight) : '0.0'}
            aria-invalid={weightInvalid || undefined}
            aria-describedby={weightInvalid ? 'weight-input-error' : undefined}
          />
          {weightInvalid && (
            <p id="weight-input-error" className="text-sm text-destructive">{t('weight.invalidWeight')}</p>
          )}
        </div>
        {bodyFatEnabled && (
          <div className="flex flex-col gap-2">
            <Label htmlFor="body-fat-input">{t('weight.bodyFatAriaLabel')}</Label>
            <Input
              id="body-fat-input"
              type="text"
              inputMode="decimal"
              value={bodyFat}
              onChange={(e) => setBodyFat(e.target.value)}
              placeholder={t('weight.bodyFatPlaceholder')}
              disabled={!bodyFatUsable}
            />
            {/* One hint either way: the field itself unlocks as soon as a
                weight is typed (design review r1 #17). */}
            <p className="text-sm text-muted-foreground">{t('weight.bodyFatHint')}</p>
          </div>
        )}
      </form>
      <AlertDialog open={confirmDelete} onOpenChange={setConfirmDelete}>
        <AlertDialogContent aria-describedby={undefined}>
          <AlertDialogHeader>
            <AlertDialogTitle>{t('weight.deleteEntryTitle')}</AlertDialogTitle>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{tc('ui.cancel')}</AlertDialogCancel>
            <AlertDialogAction variant="destructive" onClick={() => void remove()}>
              {t('weight.deleteButton')}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </ResponsiveDialog>
  );
}
