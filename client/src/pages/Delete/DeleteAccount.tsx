import { useId, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Link, useNavigate } from 'react-router';
import { useQueryClient } from '@tanstack/react-query';
import { AlertCircle, TriangleAlert } from 'lucide-react';
import { api, ApiError } from '@/api/client';
import { whenHistorySettled } from '@/hooks/useOverlayHistory';
import { useAuthStore } from '@/stores/authStore';
import { useToastStore } from '@/stores/toastStore';
import { cn } from '@/lib/utils';
import { Alert, AlertDescription } from '@/components/ui/alert';
import { buttonVariants } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardFooter, CardHeader, CardTitle } from '@/components/ui/card';
import { Checkbox } from '@/components/ui/checkbox';
import { Label } from '@/components/ui/label';
import { LoadingButton } from '@/components/app/LoadingButton';

export default function DeleteAccount() {
  const { t } = useTranslation('auth');
  const [confirmed, setConfirmed] = useState(false);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const clearUser = useAuthStore((s) => s.clearUser);
  const addToast = useToastStore((s) => s.addToast);
  const checkboxId = useId();
  const hintId = useId();

  const handleDelete = async () => {
    setError('');
    setLoading(true);
    try {
      await api('/delete', { method: 'POST' });
      // No cached data of the deleted account may outlive it in this tab.
      // The session is gone, so the destination is the login page: the
      // protected route would send a cleared user there anyway, and router
      // updates are transitions while the auth store is not, so aiming
      // anywhere else races that redirect. A step-up dialog that just closed
      // pops its history entry first; let that land.
      //
      // Unlike logout this does not reset the dashboard store: referencing it
      // from this lazy page, even through a dynamic import, makes the bundler
      // split the i18n module out of the entry chunk
      // (tests/i18nBundleSplit.test.ts). The page never reset it before.
      await whenHistorySettled();
      queryClient.clear();
      clearUser();
      // After clearUser: a change of account dismisses every toast
      // (authStore), and this one is about the account change itself.
      addToast('success', t('deleteAccount.accountDeletedSuccess'));
      navigate('/login', { replace: true });
      return;
    } catch (err) {
      setError(err instanceof ApiError ? err.message : t('deleteAccount.couldNotDelete'));
    }
    setLoading(false);
  };

  return (
    <div className="flex justify-center px-0 py-8 lg:py-16">
      <Card className="w-full max-w-sm gap-4 shadow-none">
        <CardHeader className="gap-2">
          <div className="mb-1 grid size-10 place-items-center rounded-full border border-destructive">
            <TriangleAlert className="size-5 text-destructive" aria-hidden="true" />
          </div>
          <CardTitle>
            <h1 className="text-2xl font-semibold tracking-tight">{t('deleteAccount.title')}</h1>
          </CardTitle>
          <CardDescription>{t('deleteAccount.description')}</CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-4">
          {error && (
            <Alert variant="destructive">
              <AlertCircle />
              <AlertDescription>{error}</AlertDescription>
            </Alert>
          )}
          {/* The label wraps the box so the whole 44px row is the target, not the 16px square. */}
          <Label className="flex min-h-11 cursor-pointer items-start gap-3 py-1 leading-snug font-normal">
            <Checkbox id={checkboxId} className="mt-0.5" checked={confirmed} onCheckedChange={(v) => setConfirmed(v === true)} />
            {t('deleteAccount.confirmCheckboxLabel')}
          </Label>
        </CardContent>
        <CardFooter className="flex flex-col items-stretch gap-2">
          <LoadingButton
            type="button"
            variant="destructive"
            loading={loading}
            disabled={!confirmed}
            onClick={handleDelete}
            aria-describedby={!confirmed ? hintId : undefined}
          >
            {t('deleteAccount.submit')}
          </LoadingButton>
          {!confirmed && <p id={hintId} className="text-center text-sm text-muted-foreground">{t('deleteFlow.hint')}</p>}
          <Link to="/account" className={cn(buttonVariants({ variant: 'ghost' }))}>
            {t('deleteFlow.cancel')}
          </Link>
        </CardFooter>
      </Card>
    </div>
  );
}
