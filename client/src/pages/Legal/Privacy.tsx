import { Trans, useTranslation } from 'react-i18next';
import { LegalPage } from './LegalPage';

// The imprint links stay plain anchors on purpose: importing react-router into
// the lazy Legal chunks makes Rolldown split i18n out of the entry chunk, which
// tests/i18nBundleSplit.test.ts forbids (English must ship in the entry).
export default function Privacy() {
  const { t } = useTranslation('landing');

  return (
    <LegalPage title={t('privacy.heading')} lastUpdated={t('privacy.lastUpdated')}>
      <p>{t('privacy.intro')}</p>

      <h2>{t('privacy.controller.heading')}</h2>
      <p>
        <Trans
          t={t}
          i18nKey="privacy.controller.body"
          components={{ linkImprint: <a href="/imprint" /> }}
        />
      </p>

      <h2>{t('privacy.dataWeCollect.heading')}</h2>
      <ul>
        <li>{t('privacy.dataWeCollect.items.email')}</li>
        <li>{t('privacy.dataWeCollect.items.entries')}</li>
        <li>{t('privacy.dataWeCollect.items.bodyMetrics')}</li>
        <li>{t('privacy.dataWeCollect.items.notes')}</li>
        <li>{t('privacy.dataWeCollect.items.preferences')}</li>
        <li>{t('privacy.dataWeCollect.items.authMaterial')}</li>
      </ul>

      <h2>{t('privacy.healthData.heading')}</h2>
      <p>{t('privacy.healthData.body1')}</p>
      <p>{t('privacy.healthData.body2')}</p>

      <h2>{t('privacy.legalBases.heading')}</h2>
      <ul>
        <li>
          <Trans t={t} i18nKey="privacy.legalBases.items.accountService" components={{ strong: <strong /> }} />
        </li>
        <li>
          <Trans t={t} i18nKey="privacy.legalBases.items.healthRelated" components={{ strong: <strong /> }} />
        </li>
        <li>
          <Trans t={t} i18nKey="privacy.legalBases.items.securityLogs" components={{ strong: <strong /> }} />
        </li>
      </ul>

      <h2>{t('privacy.cookies.heading')}</h2>
      <p>
        <Trans t={t} i18nKey="privacy.cookies.body" components={{ code: <code /> }} />
      </p>

      <h2>{t('privacy.logsSecurity.heading')}</h2>
      <p>{t('privacy.logsSecurity.body')}</p>

      <h2>{t('privacy.accountLinking.heading')}</h2>
      <p>{t('privacy.accountLinking.body')}</p>

      <h2>{t('privacy.subprocessors.heading')}</h2>
      <p>{t('privacy.subprocessors.intro')}</p>
      <ul>
        <li>
          <Trans t={t} i18nKey="privacy.subprocessors.items.aiEstimation" components={{ strong: <strong /> }} />
        </li>
        <li>
          <Trans
            t={t}
            i18nKey="privacy.subprocessors.items.barcodeLookups"
            components={{
              strong: <strong />,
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
        </li>
        <li>
          <Trans t={t} i18nKey="privacy.subprocessors.items.hosting" components={{ strong: <strong /> }} />
        </li>
        <li>
          <Trans t={t} i18nKey="privacy.subprocessors.items.emailDelivery" components={{ strong: <strong /> }} />
        </li>
        <li>
          <Trans t={t} i18nKey="privacy.subprocessors.items.backups" components={{ strong: <strong /> }} />
        </li>
      </ul>

      <h2>{t('privacy.internationalTransfers.heading')}</h2>
      <p>{t('privacy.internationalTransfers.body')}</p>

      <h2>{t('privacy.retention.heading')}</h2>
      <ul>
        <li>{t('privacy.retention.items.entries')}</li>
        <li>{t('privacy.retention.items.sessions')}</li>
        <li>{t('privacy.retention.items.auditLog')}</li>
        <li>{t('privacy.retention.items.consentRecord')}</li>
        <li>{t('privacy.retention.items.accountDeletion')}</li>
      </ul>

      <h2>{t('privacy.dataWeDontCollect.heading')}</h2>
      <ul>
        <li>{t('privacy.dataWeDontCollect.items.noAnalytics')}</li>
        <li>{t('privacy.dataWeDontCollect.items.noThirdPartyCookies')}</li>
        <li>{t('privacy.dataWeDontCollect.items.noDataSold')}</li>
      </ul>

      <h2>{t('privacy.rights.heading')}</h2>
      <p>
        <Trans
          t={t}
          i18nKey="privacy.rights.body1"
          components={{ linkImprint: <a href="/imprint" /> }}
        />
      </p>
      <p>
        <Trans
          t={t}
          i18nKey="privacy.rights.body2"
          components={{
            linkBayLDA: (
              <a
                href="https://www.lda.bayern.de/"
                target="_blank"
                rel="noopener noreferrer"
              />
            ),
          }}
        />
      </p>
    </LegalPage>
  );
}
