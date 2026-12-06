import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Card } from '@/components/ui/Card';

export default function Imprint() {
  const { t } = useTranslation('landing');
  // The address is optional: with no IMPRINT_ADDRESS / imprint_address setting
  // the server answers /imprint/address.svg with 404. Hide the address images
  // (and the section that consists of nothing else) instead of rendering a
  // broken-image placeholder.
  const [hasAddress, setHasAddress] = useState(true);
  const hideAddress = () => setHasAddress(false);

  return (
    <div className="mx-auto max-w-2xl py-12">
      <Card>
        <h1 className="mb-6 text-2xl font-semibold">{t('imprint.heading')}</h1>
        <div className="space-y-6 text-sm leading-relaxed text-muted-foreground">
          <div className="space-y-4">
            <h2 className="font-semibold text-foreground">{t('imprint.ddgNotice.heading')}</h2>
            {/* Address and email are rendered as server-generated SVGs as a
                deliberate protection against address/email harvesting bots. */}
            {hasAddress && (
              <img src="/imprint/address.svg" alt={t('imprint.ddgNotice.addressAlt')} className="max-w-full" onError={hideAddress} />
            )}
            <img src="/imprint/email.svg" alt={t('imprint.ddgNotice.emailAlt')} className="max-w-full" />
          </div>

          {hasAddress && (
            <div className="space-y-4">
              <h2 className="font-semibold text-foreground">{t('imprint.responsibleForContent.heading')}</h2>
              <img src="/imprint/address.svg" alt={t('imprint.responsibleForContent.addressAlt')} className="max-w-full" onError={hideAddress} />
            </div>
          )}

          <div className="space-y-2">
            <h2 className="font-semibold text-foreground">{t('imprint.disputeResolution.heading')}</h2>
            <p>{t('imprint.disputeResolution.body')}</p>
          </div>
        </div>
      </Card>
    </div>
  );
}
