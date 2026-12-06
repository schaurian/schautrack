import { useState } from 'react';
import { Trans, useTranslation } from 'react-i18next';
import { ExternalLink } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Checkbox } from '@/components/ui/checkbox';
import { useVersionInfo } from '@/hooks/useVersionInfo';
import { buildNewIssueUrl, canReportIssue } from '@/lib/version';

/** Markdown body pre-filled into the new issue, with environment details that make
 *  triage easier. Built client-side so it can include the live browser/page. */
function buildIssueBody(version: string | null): string {
  return [
    `**Version:** ${version ? `v${version}` : 'unknown'}`,
    `**Browser:** ${navigator.userAgent}`,
    `**Page:** ${window.location.href}`,
    '',
    '**Describe the issue:**',
    '',
    '**Steps to reproduce:**',
    '',
  ].join('\n');
}

export default function ReportIssueCard() {
  const { t } = useTranslation('settings');
  const { current, latest, outdated, issuesUrl, newIssueUrlTemplate, loading } = useVersionInfo();
  const [acknowledged, setAcknowledged] = useState(false);

  const displayVersion = current
    ? current.startsWith('staging') || current === 'dev'
      ? current
      : `v${current}`
    : null;

  const allowed = canReportIssue({
    hasTemplate: !!newIssueUrlTemplate,
    loading,
    outdated,
    acknowledged,
  });

  const handleReport = () => {
    if (!newIssueUrlTemplate) return;
    const url = buildNewIssueUrl(newIssueUrlTemplate, '', buildIssueBody(current));
    window.open(url, '_blank', 'noopener,noreferrer');
  };

  return (
    <div className="flex flex-col gap-4">
      <p className="text-sm text-muted-foreground">{t('reportIssue.description')}</p>

      {displayVersion && (
        <p className="text-sm">
          <span className="text-muted-foreground">{t('reportIssue.yourVersion')}</span>
          <span className={outdated ? 'font-medium text-destructive dark:text-foreground' : 'font-medium'}>{displayVersion}</span>
          {outdated && latest && (
            <span className="text-muted-foreground">{t('reportIssue.latestAvailable', { latest })}</span>
          )}
        </p>
      )}

      {outdated && (
        <div className="flex flex-col gap-3 rounded-lg border border-destructive p-3">
          <p className="text-sm text-muted-foreground">
            <Trans
              t={t}
              i18nKey="reportIssue.olderVersion"
              components={{
                issues: issuesUrl ? (
                  // The project's GitHub issues, outside the app.
                  <a href={issuesUrl} target="_blank" rel="noopener noreferrer" className="font-medium text-foreground underline underline-offset-4" />
                ) : (
                  <span />
                ),
              }}
            />
          </p>
          <label className="flex min-h-11 cursor-pointer items-start gap-3 text-sm">
            <Checkbox className="mt-0.5" checked={acknowledged} onCheckedChange={(v) => setAcknowledged(v === true)} />
            <span>
              <Trans t={t} i18nKey="reportIssue.acknowledgement" values={{ version: displayVersion }} />
            </span>
          </label>
        </div>
      )}

      <Button className="w-full" onClick={handleReport} disabled={!allowed}>
        <ExternalLink />
        {t('reportIssue.submit')}
      </Button>
    </div>
  );
}
