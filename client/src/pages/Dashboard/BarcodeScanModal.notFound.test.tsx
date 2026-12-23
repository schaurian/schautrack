import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import i18n, { i18nReady } from '@/i18n';
import { BarcodePanel } from './BarcodeScanModal';

vi.mock('@ericblade/quagga2', () => ({
  default: { init: vi.fn(), start: vi.fn(), stop: vi.fn(), onDetected: vi.fn(), offDetected: vi.fn(), decodeSingle: vi.fn() },
}));
vi.mock('@/api/barcode', () => ({ lookupBarcode: vi.fn() }));

import { lookupBarcode } from '@/api/barcode';

// The lookup answers an unknown product as 200 {ok:false, error, code}, which
// never passes the API client's error translation: the panel showed the
// server's English "Product not found." in every language.
describe('BarcodePanel refusal text', () => {
  beforeEach(async () => {
    Object.defineProperty(navigator, 'mediaDevices', { value: { getUserMedia: vi.fn().mockRejectedValue(new Error('none')) }, configurable: true });
    await i18nReady;
    await i18n.changeLanguage('de');
  });
  afterEach(async () => {
    vi.mocked(lookupBarcode).mockReset();
    await i18n.changeLanguage('en');
  });

  async function lookUp(answer: unknown) {
    vi.mocked(lookupBarcode).mockResolvedValue(answer as never);
    const user = userEvent.setup();
    render(<BarcodePanel isOpen onResult={vi.fn()} onBack={() => {}} enabledMacros={[]} />);
    await user.click(screen.getByRole('radio', { name: i18n.t('barcodeScan.manualTab', { ns: 'dashboard' }) }));
    await user.type(screen.getByPlaceholderText(i18n.t('barcodeScan.enterBarcodePlaceholder', { ns: 'dashboard' })), '4000000000000');
    await user.click(screen.getByRole('button', { name: i18n.t('barcodeScan.lookUpButton', { ns: 'dashboard' }) }));
  }

  it('says "not found" in the UI language', async () => {
    await lookUp({ ok: false, error: 'Product not found.', code: 'NOT_FOUND' });
    expect(await screen.findByText('Produkt nicht gefunden.')).toBeInTheDocument();
    expect(screen.queryByText('Product not found.')).toBeNull();
  });

  it('translates another known refusal', async () => {
    await lookUp({ ok: false, error: 'Invalid barcode format.' });
    expect(await screen.findByText(i18n.t('serverErrors.invalidBarcode', { ns: 'common' }))).toBeInTheDocument();
    expect(screen.queryByText('Invalid barcode format.')).toBeNull();
  });
});
