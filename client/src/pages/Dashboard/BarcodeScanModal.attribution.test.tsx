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

// Open Food Facts data is ODbL: the scan result credits it and links the very
// product the numbers came from, not just the site's front page.
describe('BarcodePanel Open Food Facts attribution', () => {
  beforeEach(async () => {
    Object.defineProperty(navigator, 'mediaDevices', { value: { getUserMedia: vi.fn().mockRejectedValue(new Error('none')) }, configurable: true });
    await i18nReady;
  });
  afterEach(() => {
    vi.mocked(lookupBarcode).mockReset();
  });

  async function lookUp(answer: unknown) {
    vi.mocked(lookupBarcode).mockResolvedValue(answer as never);
    const user = userEvent.setup();
    render(<BarcodePanel isOpen onResult={vi.fn()} onBack={() => {}} enabledMacros={[]} />);
    await user.click(screen.getByRole('radio', { name: i18n.t('barcodeScan.manualTab', { ns: 'dashboard' }) }));
    await user.type(screen.getByPlaceholderText(i18n.t('barcodeScan.enterBarcodePlaceholder', { ns: 'dashboard' })), '3017620422003');
    await user.click(screen.getByRole('button', { name: i18n.t('barcodeScan.lookUpButton', { ns: 'dashboard' }) }));
    await screen.findByTestId('barcode-result');
  }

  const product = { ok: true, name: 'Nutella', caloriesPer100g: 539, macrosPer100g: {}, source: 'openfoodfacts' };

  it('links the product page in the result', async () => {
    await lookUp({ ...product, sourceUrl: 'https://world.openfoodfacts.org/product/3017620422003' });
    expect(screen.getByTestId('barcode-attribution')).toHaveAttribute('href', 'https://world.openfoodfacts.org/product/3017620422003');
  });

  it('falls back to the site for a link that is not an Open Food Facts product page', async () => {
    await lookUp({ ...product, sourceUrl: 'https://evil.example/product/1' });
    expect(screen.getByTestId('barcode-attribution')).toHaveAttribute('href', 'https://world.openfoodfacts.org');
  });
});
