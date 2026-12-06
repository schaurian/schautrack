import { Trans, useTranslation } from 'react-i18next';
import { LegalPage } from './LegalPage';

export default function Terms() {
  const { t } = useTranslation('landing');

  return (
    <LegalPage title={t('terms.heading')} lastUpdated={t('terms.lastUpdated')}>
      <p>{t('terms.intro')}</p>

      <h2>{t('terms.service.heading')}</h2>
      <p>{t('terms.service.body')}</p>

      <h2>{t('terms.eligibility.heading')}</h2>
      <p>{t('terms.eligibility.body')}</p>

      <h2>{t('terms.notMedicalAdvice.heading')}</h2>
      <p>{t('terms.notMedicalAdvice.body')}</p>

      <h2>{t('terms.yourAccount.heading')}</h2>
      <p>{t('terms.yourAccount.body')}</p>

      <h2>{t('terms.accountLinking.heading')}</h2>
      <p>{t('terms.accountLinking.body')}</p>

      <h2>{t('terms.thirdPartyData.heading')}</h2>
      <p>
        <Trans
          t={t}
          i18nKey="terms.thirdPartyData.body"
          components={{
            linkOff: (
              <a
                href="https://world.openfoodfacts.org"
                target="_blank"
                rel="noopener noreferrer"
              />
            ),
            linkOdbl: (
              <a
                href="https://opendatacommons.org/licenses/odbl/1-0/"
                target="_blank"
                rel="noopener noreferrer"
              />
            ),
          }}
        />
      </p>

      <h2>{t('terms.acceptableUse.heading')}</h2>
      <p>{t('terms.acceptableUse.body')}</p>

      <h2>{t('terms.availability.heading')}</h2>
      <p>{t('terms.availability.body')}</p>

      <h2>{t('terms.termination.heading')}</h2>
      <p>{t('terms.termination.body')}</p>

      <h2>{t('terms.liability.heading')}</h2>
      <p>{t('terms.liability.body')}</p>

      <h2>{t('terms.changes.heading')}</h2>
      <p>{t('terms.changes.body')}</p>

      <h2>{t('terms.governingLaw.heading')}</h2>
      <p>{t('terms.governingLaw.body')}</p>
    </LegalPage>
  );
}
