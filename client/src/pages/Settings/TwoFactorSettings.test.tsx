import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { useState } from 'react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { ResponsiveDialog } from '@/components/app/ResponsiveDialog';
import { whenHistorySettled } from '@/hooks/useOverlayHistory';
import TwoFactorSettings from './TwoFactorSettings';

vi.mock('@/api/settings', () => ({
  setup2fa: vi.fn(),
  enable2fa: vi.fn(),
  disable2fa: vi.fn(),
  regenerateBackupCodes: vi.fn(async () => ({ ok: true, backupCodes: ['aaaa-1111', 'bbbb-2222'] })),
}));

// Fresh backup codes are shown once: closing the 2FA dialog over them asks
// first (the guard itself is covered in ResponsiveDialog.guard.test.tsx).
function Harness() {
  const [open, setOpen] = useState(true);
  return (
    <ResponsiveDialog open={open} onOpenChange={setOpen} title="Two-factor authentication">
      <TwoFactorSettings totpEnabled onUpdate={() => {}} />
    </ResponsiveDialog>
  );
}

afterEach(async () => {
  await new Promise((r) => setTimeout(r, 0));
  await whenHistorySettled();
});

describe('TwoFactorSettings backup codes', () => {
  it('asks before the dialog closes over fresh codes, and not after Done', async () => {
    const user = userEvent.setup();
    render(<Harness />);
    await user.click(await screen.findByRole('button', { name: 'Regenerate backup codes' }));
    expect(await screen.findByText('aaaa-1111')).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Close' }));
    const confirm = await screen.findByRole('alertdialog', { name: 'Close without saving the backup codes?' });
    await user.click(screen.getByRole('button', { name: 'Keep open' }));
    await waitFor(() => expect(confirm).not.toBeInTheDocument());
    expect(screen.getByText('aaaa-1111')).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Done' }));
    await user.click(screen.getByRole('button', { name: 'Close' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
    expect(screen.queryByRole('alertdialog')).not.toBeInTheDocument();
  });
});
