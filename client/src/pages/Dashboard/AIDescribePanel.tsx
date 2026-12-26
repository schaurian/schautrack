import { useEffect, useId, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { AlertCircle, Loader2, Mic, X } from 'lucide-react';
import { estimateCalories } from '@/api/ai';
import { ApiError } from '@/api/client';
import { Alert, AlertDescription } from '@/components/ui/alert';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Textarea } from '@/components/ui/textarea';
import { parseDecimalInput } from '@/lib/decimal';
import { scaleItem, sumItems, type ReviewItem } from '@/lib/aiItems';
import { AIConsentStep } from './AIConsentStep';
import type { ScanResult } from './EntryForm';

/** The server's cap for a description sent without a photo (maxAIDescriptionChars). */
export const MAX_DESCRIPTION_CHARS = 1000;

interface Props {
  onResult: (result: ScanResult) => void;
  /**
   * Every answer the server billed: it took a slot of the daily allowance
   * whether or not the user goes on to use it (they may edit and estimate
   * again, or go Back), so the count follows answers, not onResult.
   */
  onEstimated?: () => void;
  /** Leaves the view for the Add food form. */
  onBack: () => void;
  enabledMacros: string[];
  providerName: string | null;
  consented?: boolean;
  onConsent?: () => Promise<void>;
  /** Hidden, the panel drops a pending answer and starts over (as the photo view). */
  isOpen?: boolean;
}

type Phase = 'input' | 'loading' | 'review' | 'error';

interface Row extends ReviewItem {
  key: number;
  /** The grams field as typed ("120", "80,5", ""). */
  text: string;
}

/**
 * The Add food "Describe" view: type or dictate what you ate ("two eggs, a
 * slice of rye bread with butter, black coffee"); the AI answers with items
 * and grams, the user corrects the grams, and the totals fill the form, where
 * the entry is reviewed and tracked as with a photo.
 *
 * Voice is the phone keyboard's dictation, nothing of our own: the field is a
 * plain textarea that takes whatever the keyboard inserts (no key handlers, no
 * Enter-to-send, no silent maxLength cut), at 16 px so iOS does not zoom, in
 * the UI language so dictation and autocorrect pick the right one.
 */
export function AIDescribePanel({ onResult, onEstimated, onBack, enabledMacros, providerName, consented = false, onConsent, isOpen = true }: Props) {
  const { t, i18n } = useTranslation('dashboard');
  const needsConsent = providerName != null && !consented;
  const [phase, setPhase] = useState<Phase>('input');
  const [text, setText] = useState('');
  const [errorMsg, setErrorMsg] = useState('');
  const [food, setFood] = useState('');
  const [rows, setRows] = useState<Row[]>([]);
  const [itemCount, setItemCount] = useState(0);
  const fieldId = useId();
  const hintId = useId();
  const countId = useId();
  const textareaRef = useRef<HTMLTextAreaElement>(null);
  // Bumped when the view is left, so an answer that arrives after Back is
  // dropped instead of overwriting the form (as AIPhotoPanel, sweep WEB-19).
  const sessionRef = useRef(0);

  useEffect(() => {
    if (!isOpen) {
      sessionRef.current++;
      setPhase('input');
      setText('');
      setErrorMsg('');
      setRows([]);
      setFood('');
    }
  }, [isOpen]);

  const trimmed = text.trim();
  const length = [...text].length;
  const tooLong = length > MAX_DESCRIPTION_CHARS;

  const handleEstimate = async () => {
    if (!trimmed || tooLong || needsConsent) return;
    setPhase('loading');
    setErrorMsg('');
    const session = sessionRef.current;
    try {
      const res = await estimateCalories({ context: trimmed });
      if (session !== sessionRef.current) return;
      if (!res.ok || res.calories == null) {
        setErrorMsg(res.error || t('aiPhoto.errorEstimationFailed'));
        setPhase('error');
        return;
      }
      onEstimated?.();
      const items = res.items ?? [];
      if (items.length === 0) {
        // No breakdown (an older model or proxy): the totals go straight to the form.
        onResult({ calories: res.calories, name: res.food || '', macros: res.macros });
        return;
      }
      setFood(res.food || '');
      setRows(items.map((item, i) => ({ key: i, item, grams: item.grams, text: String(item.grams) })));
      setItemCount(items.length);
      setPhase('review');
    } catch (err) {
      if (session !== sessionRef.current) return;
      setErrorMsg(err instanceof ApiError ? err.message : t('aiPhoto.errorEstimationFailedRetry'));
      setPhase('error');
    }
  };

  const setGrams = (key: number, value: string) => {
    setRows((rs) => rs.map((r) => (r.key === key ? { ...r, text: value, grams: parseDecimalInput(value) } : r)));
  };
  const removeRow = (key: number) => setRows((rs) => rs.filter((r) => r.key !== key));

  const invalidGrams = rows.some((r) => r.grams == null || r.grams < 0);
  const total = sumItems(rows, enabledMacros);

  const handleUse = () => {
    if (rows.length === 0 || invalidGrams) return;
    // The AI's own summary names the meal; once items are removed it no longer
    // fits, and the remaining names say what is left.
    const name = rows.length === itemCount && food ? food : rows.map((r) => r.item.name).join(', ');
    onResult({ calories: total.calories, name, macros: enabledMacros.length > 0 ? total.macros : undefined });
  };

  const editDescription = () => {
    setPhase('input');
    setErrorMsg('');
    // Focus returns to the text the user is about to correct.
    queueMicrotask(() => textareaRef.current?.focus());
  };

  if (needsConsent) {
    return <AIConsentStep providerName={providerName} onConsent={onConsent} onDecline={onBack} testId="ai-describe-consent" />;
  }

  return (
    <div className="flex flex-col gap-4">
      <h3 className="text-base font-semibold">{t('aiDescribe.title')}</h3>

      {phase === 'input' && (
        <div className="flex flex-col gap-2">
          <label htmlFor={fieldId} className="text-sm font-medium">{t('aiDescribe.label')}</label>
          <Textarea
            ref={textareaRef}
            id={fieldId}
            name="meal-description"
            value={text}
            onChange={(e) => setText(e.target.value)}
            placeholder={t('aiDescribe.placeholder')}
            rows={4}
            lang={i18n.language}
            autoCapitalize="sentences"
            autoCorrect="on"
            spellCheck
            autoComplete="off"
            enterKeyHint="enter"
            aria-invalid={tooLong || undefined}
            aria-describedby={`${hintId} ${countId}`}
            className="min-h-28 text-base lg:text-base"
          />
          <div className="flex items-start justify-between gap-3 text-xs text-muted-foreground">
            <p id={hintId} className="flex items-start gap-1.5">
              <Mic className="mt-px size-3.5 shrink-0" aria-hidden="true" />
              <span>{t('aiDescribe.dictationHint')}</span>
            </p>
            <p id={countId} className={tooLong ? 'shrink-0 font-medium text-destructive tabular-nums' : 'shrink-0 tabular-nums'}>
              <span aria-hidden="true">{`${length}/${MAX_DESCRIPTION_CHARS}`}</span>
              <span className="sr-only">{t('aiDescribe.charCount', { used: length, max: MAX_DESCRIPTION_CHARS })}</span>
            </p>
          </div>
          {tooLong && (
            <p role="alert" className="text-sm text-destructive">{t('aiDescribe.tooLong', { max: MAX_DESCRIPTION_CHARS })}</p>
          )}
          <Button type="button" className="mt-2" onClick={handleEstimate} disabled={!trimmed || tooLong}>
            {t('aiPhoto.estimateButton')}
          </Button>
        </div>
      )}

      {phase === 'loading' && (
        <div className="flex flex-col items-center justify-center gap-3 py-12 text-muted-foreground" role="status">
          <Loader2 className="size-8 animate-spin" aria-hidden="true" />
          <span className="text-sm">{t('aiPhoto.analyzingText')}</span>
        </div>
      )}

      {phase === 'review' && (
        <div className="flex flex-col gap-3" data-testid="ai-describe-review">
          <p className="text-sm text-muted-foreground">{t('aiDescribe.reviewHint')}</p>
          {rows.length === 0 ? (
            <p className="rounded-lg border border-dashed p-4 text-center text-sm text-muted-foreground">{t('aiDescribe.noItems')}</p>
          ) : (
            <ul className="flex flex-col divide-y rounded-lg border" aria-label={t('aiDescribe.itemsLabel')}>
              {rows.map((row) => {
                const kcal = Math.round(scaleItem(row.item, row.grams).calories);
                const invalid = row.grams == null || row.grams < 0;
                return (
                  <li key={row.key} className="flex items-center gap-2 p-2 pl-3" data-testid="ai-describe-item">
                    <div className="flex min-w-0 flex-1 flex-col">
                      <span className="text-sm font-medium break-words">{row.item.name}</span>
                      <span className="text-xs text-muted-foreground tabular-nums">{t('timeline.kcal', { value: kcal })}</span>
                    </div>
                    <div className="flex shrink-0 items-center gap-1">
                      <Input
                        type="text"
                        inputMode="decimal"
                        value={row.text}
                        onChange={(e) => setGrams(row.key, e.target.value)}
                        aria-label={t('aiDescribe.gramsOf', { name: row.item.name })}
                        aria-invalid={invalid || undefined}
                        className="w-20 text-right tabular-nums"
                      />
                      <span className="text-sm text-muted-foreground" aria-hidden="true">g</span>
                    </div>
                    <Button
                      type="button"
                      variant="ghost"
                      size="icon"
                      onClick={() => removeRow(row.key)}
                      aria-label={t('aiDescribe.removeItem', { name: row.item.name })}
                    >
                      <X aria-hidden="true" />
                    </Button>
                  </li>
                );
              })}
            </ul>
          )}
          {rows.length > 0 && (
            <div className="flex flex-col gap-0.5 text-sm" data-testid="ai-describe-total">
              <p className="font-semibold tabular-nums">{t('aiDescribe.total', { value: total.calories })}</p>
              {enabledMacros.length > 0 && (
                <p className="text-xs text-muted-foreground tabular-nums">
                  {enabledMacros.map((k) => t('aiDescribe.macroGrams', { macro: t(`macros.${k}`, { ns: 'common' }), value: total.macros[k] })).join(' · ')}
                </p>
              )}
            </div>
          )}
          {invalidGrams && <p role="alert" className="text-sm text-destructive">{t('aiDescribe.invalidGrams')}</p>}
          <div className="flex flex-col gap-2 sm:flex-row-reverse">
            <Button type="button" className="sm:flex-1" onClick={handleUse} disabled={rows.length === 0 || invalidGrams}>
              {t('aiDescribe.useButton')}
            </Button>
            <Button type="button" variant="outline" className="sm:flex-1" onClick={editDescription}>{t('aiDescribe.editButton')}</Button>
          </div>
        </div>
      )}

      {phase === 'error' && (
        <div className="flex flex-col gap-3">
          <Alert variant="destructive">
            <AlertCircle aria-hidden="true" />
            <AlertDescription>{errorMsg}</AlertDescription>
          </Alert>
          <div className="flex flex-col gap-2 sm:flex-row-reverse">
            <Button type="button" className="sm:flex-1" onClick={editDescription}>{t('aiDescribe.editButton')}</Button>
            <Button type="button" variant="outline" className="sm:flex-1" onClick={onBack}>{t('ui.back', { ns: 'common' })}</Button>
          </div>
        </div>
      )}

      {providerName && (
        <p className="text-center text-xs text-muted-foreground">
          {t('aiDescribe.sentToProviderNotice', { provider: providerName })}
        </p>
      )}
    </div>
  );
}

export default AIDescribePanel;
