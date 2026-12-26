import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { AcceptedLink } from '@/types';
import { removeLink, updateLinkLabel } from '@/api/links';
import LinkSettings from './LinkSettings';

vi.mock('@/api/links', () => ({
  requestLink: vi.fn(),
  respondToLink: vi.fn(),
  removeLink: vi.fn(() => Promise.resolve({ ok: true })),
  updateLinkLabel: vi.fn(() => Promise.resolve({ ok: true })),
  setLinkShares: vi.fn(),
}));

// Cast, not annotated: the link payload's goal fields are being removed (#838),
// and only the fields below matter here.
function link(label: string | null): AcceptedLink {
  return {
    linkId: 5, userId: 9, email: 'friend@example.org', label, timezone: 'UTC',
    macros_enabled: {},
    shares: { nutrition: true, weight: true, todos: true, notes: true, savedfoods: true },
  } as AcceptedLink;
}

function renderLinks(l: AcceptedLink) {
  return render(<LinkSettings incomingRequests={[]} outgoingRequests={[]} acceptedLinks={[l]} availableSlots={0} onUpdate={() => {}} />);
}

describe('LinkSettings', () => {
  afterEach(() => vi.unstubAllGlobals());
  beforeEach(() => {
    // The share checkboxes (Radix) measure themselves; jsdom has no ResizeObserver.
    vi.stubGlobal('ResizeObserver', class { observe() {} unobserve() {} disconnect() {} });
    vi.mocked(removeLink).mockClear();
    vi.mocked(updateLinkLabel).mockClear();
  });

  // Both sides start sharing nothing, so a fresh link showed nothing on either
  // dashboard; the row now says how the friend's day appears.
  it('explains that each side chooses what to share', () => {
    renderLinks(link('Partner'));
    expect(screen.getByText(/Their day appears on your dashboard once they share something with you/)).toBeInTheDocument();
  });

  it('asks before removing a link (WEB-25)', async () => {
    const user = userEvent.setup();
    renderLinks(link('Partner'));
    await user.click(screen.getByRole('button', { name: 'Remove' }));
    expect(removeLink).not.toHaveBeenCalled();
    const dialog = screen.getByRole('alertdialog', { name: 'Remove Partner?' });
    await user.click(screen.getByRole('button', { name: 'Cancel' }));
    expect(removeLink).not.toHaveBeenCalled();
    expect(dialog).not.toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Remove' }));
    await user.click(screen.getByRole('button', { name: 'Remove link' }));
    expect(removeLink).toHaveBeenCalledWith(5);
  });

  it('opens the label editor with the current label, not the one seen at mount (WEB-16)', async () => {
    const user = userEvent.setup();
    const { rerender } = renderLinks(link('First'));
    // Another tab renamed it; this tab's settings query refetched.
    rerender(<LinkSettings incomingRequests={[]} outgoingRequests={[]} acceptedLinks={[link('Second')]} availableSlots={0} onUpdate={() => {}} />);
    await user.click(screen.getByRole('button', { name: /Second/ }));
    const input = screen.getByRole('textbox');
    expect(input).toHaveValue('Second');
    await user.keyboard('{Enter}');
    // Nothing changed, so nothing is written back.
    expect(updateLinkLabel).not.toHaveBeenCalled();
  });
});
