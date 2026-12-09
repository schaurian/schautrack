import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { Pencil, Plus } from 'lucide-react';
import { getNote, saveNote } from '@/api/notes';
import { useToastStore } from '@/stores/toastStore';
import { ResponsiveDialog } from '@/components/app/ResponsiveDialog';
import { LoadingButton } from '@/components/app/LoadingButton';
import { Button } from '@/components/ui/button';
import { Textarea } from '@/components/ui/textarea';
import { cn } from '@/lib/utils';

const MAX_NOTE = 10000;
/** The counter shows from here on. */
const NOTE_COUNTER_FROM = 9000;

interface Props {
  date: string;
  userId: number;
  canEdit: boolean;
}

/**
 * The day's note as a card row. Editing happens in a dialog with an explicit
 * Save: the draft is taken from the note when the dialog opens, so a refetch
 * (SSE note-change, refocus) never overwrites what is being typed.
 */
export default function NoteEditor({ date, userId, canEdit }: Props) {
  const { t } = useTranslation('dashboard');
  const { t: tc } = useTranslation('common');
  const queryClient = useQueryClient();
  const [open, setOpen] = useState(false);
  const [draft, setDraft] = useState('');
  const [saving, setSaving] = useState(false);

  const { data } = useQuery({
    queryKey: ['note', userId, date],
    queryFn: () => getNote(date, userId),
    enabled: !!date && !!userId,
  });

  if (!data?.enabled) return null;
  const content = data.content || '';
  if (!content && !canEdit) return null;

  const openEditor = () => {
    setDraft(content);
    setOpen(true);
  };

  const save = async () => {
    if (draft === content) {
      setOpen(false);
      return;
    }
    setSaving(true);
    try {
      await saveNote(date, draft);
      queryClient.setQueryData(['note', userId, date], { ...data, content: draft });
      queryClient.invalidateQueries({ queryKey: ['note', userId, date] });
      useToastStore.getState().addToast('success', t('status.saved', { ns: 'settings' }));
      setOpen(false);
    } catch (err) {
      useToastStore.getState().addToast('error', err instanceof Error ? err.message : t('notes.toastSaveFailed'));
    }
    setSaving(false);
  };

  return (
    <section aria-labelledby="note-heading" className="rounded-xl border bg-card p-4 text-card-foreground lg:p-6">
      <div className="flex items-start justify-between gap-3">
        <div className="min-w-0 flex-1">
          <h2 id="note-heading" className="text-base font-semibold">{t('notes.sectionTitle')}</h2>
          {content && (
            <p data-testid="note-text" className="mt-1 line-clamp-3 text-sm whitespace-pre-wrap text-muted-foreground">
              {content}
            </p>
          )}
        </div>
        {canEdit && (
          <Button variant="outline" size="sm" onClick={openEditor}>
            {content ? <Pencil aria-hidden="true" /> : <Plus aria-hidden="true" />}
            {content ? t('dayCards.editNote') : t('dayCards.addNote')}
          </Button>
        )}
      </div>
      {canEdit && (
        <ResponsiveDialog
          open={open}
          onOpenChange={setOpen}
          title={content ? t('dayCards.editNote') : t('dayCards.addNote')}
          footer={
            <>
              <Button type="button" variant="outline" onClick={() => setOpen(false)}>
                {tc('ui.cancel')}
              </Button>
              <LoadingButton type="button" onClick={() => void save()} loading={saving}>
                {tc('ui.save')}
              </LoadingButton>
            </>
          }
        >
          <div className="flex flex-col gap-2 pt-1">
            <Textarea
              value={draft}
              onChange={(e) => setDraft(e.target.value)}
              maxLength={MAX_NOTE}
              placeholder={t('notes.placeholder')}
              aria-label={t('notes.sectionTitle')}
              rows={6}
              data-autofocus=""
              className="min-h-36 resize-y"
            />
            {/* Only near the limit: a permanent "0 / 10000" was noise (design review r1 #10). */}
            {draft.length >= NOTE_COUNTER_FROM && (
              <p data-testid="note-count" className={cn('text-right text-xs tabular-nums', draft.length > 9500 ? 'text-destructive' : 'text-muted-foreground')}>
                {t('notes.charCount', { count: draft.length })}
              </p>
            )}
          </div>
        </ResponsiveDialog>
      )}
    </section>
  );
}
