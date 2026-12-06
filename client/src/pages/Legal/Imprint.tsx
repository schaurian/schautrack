import { useTranslation } from 'react-i18next';
import { LegalPage } from './LegalPage';

// The server renders the address and email as light-grey text on a
// transparent SVG; inverting it in light mode keeps it readable on white.
const svgClass = 'max-w-full self-start invert dark:invert-0';

export default function Imprint() {
  const { t } = useTranslation('landing');

  return (
    <LegalPage title={t('imprint.heading')}>
      <section className="flex flex-col gap-4">
        <h2>{t('imprint.ddgNotice.heading')}</h2>
        {/* Address and email are rendered as server-generated SVGs as a
            deliberate protection against address/email harvesting bots. */}
        <img src="/imprint/address.svg" alt={t('imprint.ddgNotice.addressAlt')} className={svgClass} />
        <img src="/imprint/email.svg" alt={t('imprint.ddgNotice.emailAlt')} className={svgClass} />
      </section>

      <section className="flex flex-col gap-4">
        <h2>{t('imprint.responsibleForContent.heading')}</h2>
        <img src="/imprint/address.svg" alt={t('imprint.responsibleForContent.addressAlt')} className={svgClass} />
      </section>

      <section className="flex flex-col gap-2">
        <h2>{t('imprint.disputeResolution.heading')}</h2>
        <p>{t('imprint.disputeResolution.body')}</p>
      </section>
    </LegalPage>
  );
}
