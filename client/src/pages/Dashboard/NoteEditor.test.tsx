import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { fireEvent, render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import NoteEditor from './NoteEditor';

vi.mock('@/api/notes', () => ({ getNote: vi.fn(), saveNote: vi.fn() }));

import { getNote } from '@/api/notes';

// Design review r1 #10: one "Add a note" sheet on every platform, and the
// character counter only near the limit, not a permanent "0 / 10000".
describe('NoteEditor', () => {
  it('shows the counter only near the limit', async () => {
    vi.mocked(getNote).mockResolvedValue({ enabled: true, content: '' } as never);
    const user = userEvent.setup();
    render(
      <QueryClientProvider client={new QueryClient()}>
        <NoteEditor date="2026-12-09" userId={1} canEdit />
      </QueryClientProvider>,
    );
    await user.click(await screen.findByRole('button', { name: 'Add a note' }));
    const box = screen.getByRole('textbox', { name: 'Notes' });
    await user.type(box, 'walked 5 km');
    expect(screen.queryByTestId('note-count')).not.toBeInTheDocument();
    fireEvent.change(box, { target: { value: 'x'.repeat(8999) } });
    expect(screen.queryByTestId('note-count')).not.toBeInTheDocument();
    fireEvent.change(box, { target: { value: 'x'.repeat(9000) } });
    expect(screen.getByTestId('note-count')).toBeInTheDocument();
  });
});
