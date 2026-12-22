import { useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { AlertCircle, CheckCircle2, FileJson } from 'lucide-react';
import { importData } from '@/api/settings';
import { ApiError } from '@/api/client';
import { Alert, AlertDescription } from '@/components/ui/alert';
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from '@/components/ui/alert-dialog';
import { Button } from '@/components/ui/button';
import { Checkbox } from '@/components/ui/checkbox';
import { LoadingButton } from '@/components/app/LoadingButton';

/**
 * Restore from a JSON export. Import replaces every list the file carries
 * (entries, weights, todos, notes, saved foods, weight goals). Settings are
 * replaced only when the user ticks the box in the confirmation, which names
 * them: the file's goals, macros, unit and timezone used to overwrite the
 * account's without a word (WEB-10). Step-up has a
 * grace window, so re-auth alone would let someone who just authenticated for
 * an unrelated setting replace their history with one mis-click: an explicit
 * AlertDialog confirmation is required independent of step-up state.
 */
export default function ImportData({ onImported }: { onImported: () => void }) {
  const { t } = useTranslation('settings');
  const fileInputRef = useRef<HTMLInputElement>(null);
  const [loading, setLoading] = useState(false);
  const [message, setMessage] = useState<{ type: 'success' | 'error'; text: string } | null>(null);
  const [fileName, setFileName] = useState<string | null>(null);
  const [confirmOpen, setConfirmOpen] = useState(false);
  const [includeSettings, setIncludeSettings] = useState(false);

  const handleFileChange = () => {
    const file = fileInputRef.current?.files?.[0];
    setFileName(file ? file.name : null);
    setMessage(null);
  };

  const handleImport = async () => {
    const file = fileInputRef.current?.files?.[0];
    if (!file) return;
    setLoading(true);
    setMessage(null);
    try {
      const result = await importData(file, false, includeSettings);
      if (result.ok) {
        setMessage({ type: 'success', text: result.message || t('data.importSuccess') });
        onImported();
      } else {
        setMessage({ type: 'error', text: result.error || t('data.importFailed') });
      }
    } catch (err) {
      setMessage({ type: 'error', text: err instanceof ApiError ? err.message : t('data.importFailed') });
    }
    setLoading(false);
    if (fileInputRef.current) fileInputRef.current.value = '';
    setFileName(null);
    setIncludeSettings(false);
  };

  return (
    <div className="flex flex-col gap-4">
      <p className="text-sm text-muted-foreground">{t('data.importDescription')}</p>
      {message && (
        <Alert variant={message.type === 'error' ? 'destructive' : 'default'}>
          {message.type === 'error' ? <AlertCircle /> : <CheckCircle2 />}
          <AlertDescription>{message.text}</AlertDescription>
        </Alert>
      )}
      <input ref={fileInputRef} type="file" accept=".json,application/json" className="hidden" onChange={handleFileChange} />
      <Button
        type="button"
        variant="outline"
        onClick={() => fileInputRef.current?.click()}
        className="h-auto min-h-14 w-full justify-start border-dashed py-3 font-normal lg:h-auto"
      >
        <FileJson className="text-muted-foreground" />
        <span className="truncate">{fileName ?? t('data.chooseFile')}</span>
      </Button>
      <LoadingButton variant="destructive" className="w-full" onClick={() => setConfirmOpen(true)} loading={loading} disabled={!fileName}>
        {t('data.importButton')}
      </LoadingButton>

      <AlertDialog open={confirmOpen} onOpenChange={setConfirmOpen}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t('confirmImport.title')}</AlertDialogTitle>
            <AlertDialogDescription>
              {t('confirmImport.descriptionPrefix')}
              {fileName ? <> <span className="font-medium text-foreground">{fileName}</span></> : ''} {t('confirmImport.descriptionSuffix')}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <label className="flex min-h-11 cursor-pointer items-start gap-3 text-sm">
            <Checkbox
              className="mt-0.5"
              checked={includeSettings}
              onCheckedChange={(v) => setIncludeSettings(v === true)}
            />
            <span className="flex flex-col gap-1">
              <span>{t('confirmImport.includeSettings')}</span>
              <span className="text-muted-foreground">{t('confirmImport.includeSettingsHint')}</span>
            </span>
          </label>
          <AlertDialogFooter>
            <AlertDialogCancel>{t('confirmImport.cancel')}</AlertDialogCancel>
            <AlertDialogAction variant="destructive" onClick={handleImport}>{t('confirmImport.replaceAll')}</AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}
