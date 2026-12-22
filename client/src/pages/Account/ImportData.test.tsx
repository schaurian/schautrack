import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import ImportData from './ImportData';

// The import used to overwrite the account's goals, macros, unit and timezone
// with the file's without saying so (WEB-10). The confirmation now names the
// settings and asks; unticked, the server is told to leave them alone.

const apiMock = vi.fn();
vi.mock('@/api/client', async (orig) => ({
  ...(await orig<typeof import('@/api/client')>()),
  api: (...args: unknown[]) => apiMock(...args),
}));

async function importWith(tick: boolean) {
  render(<ImportData onImported={() => {}} />);
  const input = document.querySelector('input[type="file"]') as HTMLInputElement;
  await userEvent.upload(input, new File(['{}'], 'backup.json', { type: 'application/json' }));
  await userEvent.click(screen.getByRole('button', { name: /^Import$/ }));
  const dialog = await screen.findByRole('alertdialog');
  expect(dialog).toHaveTextContent('weight unit, timezone');
  const box = screen.getByRole('checkbox', { name: /Also replace my settings/ });
  expect(box).not.toBeChecked();
  if (tick) await userEvent.click(box);
  await userEvent.click(screen.getByRole('button', { name: /^Replace all entries$/ }));
  await waitFor(() => expect(apiMock).toHaveBeenCalled());
  const body = apiMock.mock.calls[0][1].body as FormData;
  return body.get('settings');
}

describe('ImportData settings choice', () => {
  beforeEach(() => {
    apiMock.mockReset();
    apiMock.mockResolvedValue({ ok: true, message: 'Imported.' });
  });

  it('leaves settings alone unless the box is ticked', async () => {
    expect(await importWith(false)).toBe('skip');
  });

  it('replaces settings when the box is ticked', async () => {
    expect(await importWith(true)).toBe('replace');
  });
});
