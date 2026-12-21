import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { User } from '@/types';
import { saveAiSettings } from '@/api/settings';
import { setAIPhotoConsent } from '@/api/ai';
import AISettings from './AISettings';

vi.mock('@/api/settings', () => ({ saveAiSettings: vi.fn().mockResolvedValue({ ok: true }) }));
vi.mock('@/api/ai', () => ({ setAIPhotoConsent: vi.fn().mockResolvedValue({ ok: true }) }));

const base = { preferredAiProvider: 'openai', aiModel: '', hasAiKey: false, hasGlobalAiKey: false } as unknown as User;

// Design review r1 #24: the AI card shows what is saved, names what its
// destructive button removes, and lets a photo consent be withdrawn.
describe('AISettings', () => {
  beforeEach(() => vi.clearAllMocks());

  it('with a key: says it is saved and offers "Remove my API key" with what else it resets', async () => {
    const user = userEvent.setup();
    render(<AISettings user={{ ...base, hasAiKey: true, aiKeyLast4: 'abcd' }} onSave={() => {}} />);
    expect(screen.getByTestId('ai-key-saved')).toHaveTextContent('Your API key ending in abcd is saved.');
    expect(screen.getByText('Removes your key and resets the provider and model to the defaults.')).toBeVisible();
    expect(screen.queryByRole('button', { name: 'Clear All' })).toBeNull();
    await user.click(screen.getByRole('button', { name: 'Remove my API key' }));
    expect(saveAiSettings).toHaveBeenCalledWith({ clear_settings: 'true' });
  });

  it('without a key: only "Reset to defaults", and nothing when there is nothing to reset', () => {
    const { unmount } = render(<AISettings user={base} onSave={() => {}} />);
    expect(screen.getByRole('button', { name: 'Reset to defaults' })).toBeVisible();
    expect(screen.queryByRole('button', { name: 'Remove my API key' })).toBeNull();
    unmount();
    render(<AISettings user={{ ...base, preferredAiProvider: '' }} onSave={() => {}} />);
    expect(screen.queryByRole('button', { name: 'Reset to defaults' })).toBeNull();
  });

  it('disables the key field and says why when the server cannot store keys', () => {
    const { unmount } = render(<AISettings user={{ ...base, aiKeyStorageAvailable: false }} onSave={() => {}} />);
    expect(screen.getByLabelText('API key')).toBeDisabled();
    expect(screen.getByTestId('ai-key-storage-off')).toHaveTextContent("This server can't store personal API keys");
    unmount();
    render(<AISettings user={{ ...base, aiKeyStorageAvailable: true }} onSave={() => {}} />);
    expect(screen.getByLabelText('API key')).toBeEnabled();
    expect(screen.queryByTestId('ai-key-storage-off')).toBeNull();
  });

  it('shows the consent on file and withdraws it', async () => {
    const user = userEvent.setup();
    const onSave = vi.fn();
    render(<AISettings user={{ ...base, aiPhotoConsentProvider: 'OpenAI' }} onSave={onSave} />);
    expect(screen.getByTestId('ai-consent-row')).toHaveTextContent('Food photos go to OpenAI when you tap Estimate.');
    await user.click(screen.getByRole('button', { name: 'Withdraw photo consent' }));
    expect(setAIPhotoConsent).toHaveBeenCalledWith(false);
    await waitFor(() => expect(onSave).toHaveBeenCalled());
  });

  it('has no consent row without a consent on file', () => {
    render(<AISettings user={base} onSave={() => {}} />);
    expect(screen.queryByTestId('ai-consent-row')).toBeNull();
  });

  it('says "Saved" once a model change has saved', async () => {
    const user = userEvent.setup();
    render(<AISettings user={base} onSave={() => {}} />);
    expect(screen.getByTestId('ai-settings-status')).toHaveTextContent('');
    await user.type(screen.getByLabelText('Model (optional)'), 'gpt-5');
    await waitFor(() => expect(screen.getByTestId('ai-settings-status')).toHaveTextContent('Saved'), { timeout: 4000 });
  });
});
