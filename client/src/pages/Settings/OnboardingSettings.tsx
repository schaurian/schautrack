import { useTranslation } from 'react-i18next';
import { Button } from '@/components/ui/button';
import { useOnboardingStore } from '@/stores/onboardingStore';
import { SettingsCard } from './SettingsSection';

/** Replays the welcome tour. The tour itself is mounted in Layout. */
export default function OnboardingSettings() {
  const { t } = useTranslation('settings');
  const start = useOnboardingStore((s) => s.start);

  return (
    <SettingsCard title={t('onboarding.heading')} description={t('onboarding.description')}>
      <Button variant="outline" className="w-full sm:w-auto sm:self-start" onClick={start} data-testid="replay-tour">
        {t('onboarding.button')}
      </Button>
    </SettingsCard>
  );
}
