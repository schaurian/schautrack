import { useEffect } from 'react';
import { useTranslation } from 'react-i18next';
import { Link } from 'react-router';
import { FileQuestion } from 'lucide-react';
import { useAuthStore } from '@/stores/authStore';
import { Button } from '@/components/ui/button';
import { EmptyState } from '@/components/app/EmptyState';

/** Unknown path, in whichever shell is active. */
export default function NotFound() {
  const { t } = useTranslation('common');
  const user = useAuthStore((s) => s.user);

  useEffect(() => {
    const previous = document.title;
    document.title = t('notFound.title');
    return () => { document.title = previous; };
  }, [t]);

  return (
    <div className="py-12">
      <EmptyState
        icon={FileQuestion}
        title={t('notFound.title')}
        titleAs="h1"
        body={t('notFound.body')}
        action={
          <Button asChild>
            {user ? <Link to="/dashboard">{t('notFound.toToday')}</Link> : <Link to="/">{t('notFound.toHome')}</Link>}
          </Button>
        }
      />
    </div>
  );
}
