import type * as React from 'react';
import { useLayoutEffect, useRef } from 'react';
import { XIcon } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { Button } from '@/components/ui/button';
import { Dialog, DialogContent, DialogDescription, DialogTitle } from '@/components/ui/dialog';
import { Drawer, DrawerContent, DrawerDescription, DrawerTitle } from '@/components/ui/drawer';
import { useMediaQuery } from '@/hooks/useMediaQuery';
import { useOverlayHistory } from '@/hooks/useOverlayHistory';
import { cn } from '@/lib/utils';

export interface ResponsiveDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  /** Accessible name ("Add food", "Time of day", …). */
  title: string;
  /** Rendered muted under the title; sr-only when `hideDescription`. */
  description?: string;
  hideDescription?: boolean;
  /** E.g. a Back icon button for in-dialog views. */
  headerStart?: React.ReactNode;
  /** Sticky action row (primary action last, full width on mobile). */
  footer?: React.ReactNode;
  /**
   * Keep the footer buttons in one right-aligned row on phones too, as the
   * apps' sheets do, instead of stacking them full width. For a footer of two
   * or three short buttons.
   */
  footerRow?: boolean;
  /** Call e.preventDefault() to keep it open. */
  onEscapeKeyDown?: (e: KeyboardEvent) => void;
  className?: string;
  bodyProps?: React.HTMLAttributes<HTMLDivElement> & { 'data-modal-layer'?: string };
  /** On the dialog element itself (e.g. 'welcome-tour'). */
  'data-testid'?: string;
  /** Overrides for the header close button (its own label or test id). */
  closeButtonProps?: { 'aria-label'?: string; 'data-testid'?: string };
  children: React.ReactNode;
}

const TABBABLE =
  'a[href], button:not([disabled]), input:not([disabled]):not([type="hidden"]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';

// Open ResponsiveDialogs, oldest first; the last one is on top. Radix moves its
// Escape listener to a new dialog only a render after the dialog is on screen,
// so for that moment Escape reaches the dialog underneath and would close it,
// leaving the new one up (a step-up prompt over the Change Password form).
// Registering here in a layout effect, in the commit that opens the dialog,
// lets the dialog Radix asked hand Escape to the real top one. Radix stays the
// only Escape listener, so a Select or Popover above a dialog keeps its own.
type EscapeEntry = { escape: (e: KeyboardEvent) => void; close: () => void };
const escapeStack: EscapeEntry[] = [];

function isCoarsePointer(): boolean {
  return typeof window.matchMedia === 'function' && window.matchMedia('(pointer: coarse)').matches;
}

// Keyboard and screen-reader users land on the first field (a child can mark
// it with data-autofocus). On touch the heading takes focus instead: focusing
// an input there pops the on-screen keyboard over the quick-add chips, the main
// mobile flow, while a screen reader still starts inside with the name read.
function focusInitial(e: Event) {
  const content = e.target as HTMLElement | null;
  if (!content) return;
  e.preventDefault();
  const target = isCoarsePointer()
    ? content.querySelector<HTMLElement>('[data-sheet-title]')
    : content.querySelector<HTMLElement>('[data-autofocus]') ??
      Array.from(content.querySelectorAll<HTMLElement>(TABBABLE)).find(
        (el) => el.tabIndex >= 0 && !el.closest('[data-dialog-close]'),
      );
  (target ?? content).focus();
}

/**
 * The one overlay for app content: a bottom drawer (vaul) below 768px and a
 * centred dialog from 768px up. Phone Back closes it (useOverlayHistory).
 * AlertDialog, Popover and DropdownMenu stay as they are and push no history.
 */
export function ResponsiveDialog({
  open,
  onOpenChange,
  title,
  description,
  hideDescription,
  headerStart,
  footer,
  footerRow = false,
  onEscapeKeyDown,
  className,
  bodyProps,
  'data-testid': testId,
  closeButtonProps,
  children,
}: ResponsiveDialogProps) {
  const { t } = useTranslation('common');
  const desktop = useMediaQuery('(min-width: 768px)');
  useOverlayHistory(open, () => onOpenChange(false));

  // Radix returns focus to a DialogTrigger, and callers open this from their
  // own buttons, so remember what had focus at open (layout effects run before
  // Radix moves focus in its passive effect) and hand it back on close.
  const escapeEntry = useRef<EscapeEntry | null>(null);
  const latest = useRef({ onEscapeKeyDown, onOpenChange });
  useLayoutEffect(() => { latest.current = { onEscapeKeyDown, onOpenChange }; });
  useLayoutEffect(() => {
    if (!open) return;
    const entry: EscapeEntry = {
      escape: (e) => latest.current.onEscapeKeyDown?.(e),
      close: () => latest.current.onOpenChange(false),
    };
    escapeEntry.current = entry;
    escapeStack.push(entry);
    return () => {
      const i = escapeStack.indexOf(entry);
      if (i !== -1) escapeStack.splice(i, 1);
      escapeEntry.current = null;
    };
  }, [open]);
  const handleEscapeKeyDown = (e: KeyboardEvent) => {
    const top = escapeStack[escapeStack.length - 1];
    if (!top || top === escapeEntry.current) {
      onEscapeKeyDown?.(e);
      return;
    }
    // Not ours: the dialog on top decides, through its own onEscapeKeyDown.
    top.escape(e);
    const keepOpen = e.defaultPrevented;
    e.preventDefault();
    if (!keepOpen) top.close();
  };

  const returnFocus = useRef<HTMLElement | null>(null);
  useLayoutEffect(() => {
    if (open) returnFocus.current = document.activeElement as HTMLElement | null;
  }, [open]);
  const restoreFocus = (e: Event) => {
    e.preventDefault();
    const el = returnFocus.current;
    returnFocus.current = null;
    if (el?.isConnected) el.focus();
  };

  const Title = desktop ? DialogTitle : DrawerTitle;
  const Description = desktop ? DialogDescription : DrawerDescription;

  const header = (
    <div className="flex items-center gap-2 px-4 pt-2 pb-2 md:px-6 md:pt-6">
      {headerStart}
      <Title data-sheet-title tabIndex={-1} className="min-w-0 flex-1 text-base font-semibold leading-snug outline-none">
        {title}
      </Title>
      <Button
        type="button"
        variant="ghost"
        size="icon-sm"
        data-dialog-close=""
        aria-label={t('ui.close')}
        {...closeButtonProps}
        onClick={() => onOpenChange(false)}
      >
        <XIcon />
      </Button>
    </div>
  );
  const desc = description ? (
    <Description className={cn('px-4 pb-2 text-sm text-muted-foreground md:px-6', hideDescription && 'sr-only')}>
      {description}
    </Description>
  ) : null;
  const body = (
    <div {...bodyProps} className={cn('min-h-0 flex-1 overflow-y-auto px-4 pb-4 md:px-6', bodyProps?.className)}>
      {children}
    </div>
  );
  const foot = footer ? (
    <div
      data-testid="dialog-footer"
      className={cn(
        'flex gap-2 border-t bg-background px-4 pt-3 pb-[calc(0.75rem+env(safe-area-inset-bottom))] md:flex-row md:justify-end md:px-6 md:pb-6',
        footerRow ? 'flex-row items-center justify-end' : 'flex-col',
      )}
    >
      {footer}
    </div>
  ) : null;
  const describedBy = description ? {} : { 'aria-describedby': undefined };
  const contentProps = { 'data-testid': testId, ...describedBy };

  if (desktop) {
    return (
      <Dialog open={open} onOpenChange={onOpenChange}>
        <DialogContent
          showCloseButton={false}
          onOpenAutoFocus={focusInitial}
          onCloseAutoFocus={restoreFocus}
          onEscapeKeyDown={handleEscapeKeyDown}
          className={cn('flex max-h-[90dvh] flex-col gap-0 p-0 sm:max-w-lg', className)}
          {...contentProps}
        >
          {header}
          {desc}
          {body}
          {foot}
        </DialogContent>
      </Dialog>
    );
  }

  return (
    <Drawer open={open} onOpenChange={onOpenChange} handleOnly repositionInputs>
      <DrawerContent
        onOpenAutoFocus={focusInitial}
        onCloseAutoFocus={restoreFocus}
        onEscapeKeyDown={handleEscapeKeyDown}
        className={cn('max-h-[90dvh]', className)}
        {...contentProps}
      >
        {header}
        {desc}
        {body}
        {foot}
      </DrawerContent>
    </Drawer>
  );
}

export default ResponsiveDialog;
