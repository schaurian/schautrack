import { useId, useState } from 'react';
import { useTranslation } from 'react-i18next';

/**
 * The health-data consent line under the plan details: what happens to the
 * data in plain words, with the legal basis (Art. 9(2)(a) GDPR) one tap away
 * behind "Why we ask" instead of in the sentence everyone reads.
 */
export function ConsentNotice() {
  const { t } = useTranslation('dashboard');
  const [open, setOpen] = useState(false);
  const id = useId();
  return (
    <div className="flex flex-col gap-1 text-xs text-muted-foreground" data-testid="consent-notice">
      <p>
        {t('plan.metricsForm.consentNotice')}{' '}
        <button
          type="button"
          // Below lg a 44px-tall hit area around the inline link; the negative
          // margin keeps the line height of the sentence it sits in.
          className="inline-flex min-h-11 -my-3.5 items-center align-baseline whitespace-nowrap font-medium text-foreground underline underline-offset-4 lg:my-0 lg:inline lg:min-h-0"
          aria-expanded={open}
          aria-controls={id}
          onClick={() => setOpen((o) => !o)}
        >
          {t('plan.metricsForm.consentWhyLink')}
        </button>
      </p>
      {open && <p id={id}>{t('plan.metricsForm.consentWhy')}</p>}
    </div>
  );
}
