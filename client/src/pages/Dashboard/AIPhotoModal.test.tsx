import { cleanup, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { AIPhotoPanel } from './AIPhotoModal';

// Design review r1, P1 #3: the photo view names the provider the operator
// configured (never a hard-coded one), and on first use nothing is captured
// or sent before the user agrees to send photos there.

const getUserMedia = vi.fn();

beforeEach(() => {
  getUserMedia.mockReset();
  getUserMedia.mockRejectedValue(new Error('no camera in jsdom'));
  Object.defineProperty(navigator, 'mediaDevices', { value: { getUserMedia }, configurable: true });
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

const panel = (props: Partial<Parameters<typeof AIPhotoPanel>[0]> = {}) => (
  <AIPhotoPanel onResult={() => {}} onBack={() => {}} enabledMacros={[]} providerName="Google Gemini" {...props} />
);

describe('AI photo disclosure and consent', () => {
  it('asks before first use, naming the configured provider, and starts no camera', async () => {
    const onConsent = vi.fn().mockResolvedValue(undefined);
    const user = userEvent.setup();
    render(panel({ consented: false, onConsent }));

    expect(screen.getByTestId('ai-photo-consent')).toBeInTheDocument();
    expect(screen.getByText('Your food photos and descriptions will be sent to Google Gemini for analysis')).toBeInTheDocument();
    expect(screen.queryByText(/OpenAI/)).toBeNull();
    expect(screen.queryByRole('button', { name: 'Estimate' })).toBeNull();
    expect(screen.queryByRole('button', { name: 'Capture photo' })).toBeNull();
    expect(getUserMedia).not.toHaveBeenCalled();

    await user.click(screen.getByRole('button', { name: 'Agree and continue' }));
    expect(onConsent).toHaveBeenCalledTimes(1);
  });

  it('"Not now" leaves the photo view without consenting', async () => {
    const onConsent = vi.fn();
    const onBack = vi.fn();
    const user = userEvent.setup();
    render(panel({ consented: false, onConsent, onBack }));
    await user.click(screen.getByRole('button', { name: 'Not now' }));
    expect(onBack).toHaveBeenCalledTimes(1);
    expect(onConsent).not.toHaveBeenCalled();
  });

  it('a failed save keeps the consent step and says so', async () => {
    const user = userEvent.setup();
    render(panel({ consented: false, onConsent: vi.fn().mockRejectedValue(new Error('500')) }));
    await user.click(screen.getByRole('button', { name: 'Agree and continue' }));
    expect(await screen.findByText('Could not save your choice. Please try again.')).toBeInTheDocument();
    expect(screen.getByTestId('ai-photo-consent')).toBeInTheDocument();
  });

  it('once consented, shows the capture view with the same provider line', async () => {
    render(panel({ consented: true }));
    expect(screen.queryByTestId('ai-photo-consent')).toBeNull();
    expect(screen.getByText('Your photo will be sent to Google Gemini for analysis')).toBeInTheDocument();
    await waitFor(() => expect(getUserMedia).toHaveBeenCalled());
  });
});
