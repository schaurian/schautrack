import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useNavigate } from 'react-router';
import { api, ApiError } from '@/api/client';
import { useAuthStore } from '@/stores/authStore';
import { Button } from '@/components/legacy/Button';
import { Card } from '@/components/legacy/Card';
import { Alert } from '@/components/legacy/Alert';

export default function DeleteAccount() {
  const { t } = useTranslation('auth');
  const [confirm, setConfirm] = useState(false);
  const [error, setError] = useState('');
  const [success, setSuccess] = useState('');
  const [loading, setLoading] = useState(false);
  const navigate = useNavigate();
  const { clearUser } = useAuthStore();

  const handleDelete = async () => {
    setError('');
    setLoading(true);
    try {
      await api('/delete', { method: 'POST' });
      setSuccess(t('deleteAccount.accountDeletedSuccess'));
      clearUser();
      setTimeout(() => navigate('/'), 2000);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : t('deleteAccount.couldNotDelete'));
    }
    setLoading(false);
  };

  return (
    <div className="flex justify-center py-12">
      <Card className="w-full max-w-sm">
        <h1 className="mb-2 text-xl font-semibold text-destructive">{t('deleteAccount.title')}</h1>
        <p className="mb-6 text-sm text-muted-foreground">
          {t('deleteAccount.description')}
        </p>
        {error && <Alert type="error" message={error} className="mb-4" />}
        {success && <Alert type="success" message={success} className="mb-4" />}
        {!success && (
          <div className="flex flex-col gap-4">
            <label className="flex items-start gap-2 text-sm">
              <input
                type="checkbox"
                checked={confirm}
                onChange={(e) => setConfirm(e.target.checked)}
                className="mt-1"
              />
              <span>{t('deleteAccount.confirmCheckboxLabel')}</span>
            </label>
            <Button
              type="button"
              variant="destructive"
              loading={loading}
              disabled={!confirm}
              onClick={handleDelete}
            >
              {t('deleteAccount.submit')}
            </Button>
          </div>
        )}
      </Card>
    </div>
  );
}
