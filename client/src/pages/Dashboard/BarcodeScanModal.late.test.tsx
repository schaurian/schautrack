import { act, render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { BarcodePanel } from './BarcodeScanModal';

vi.mock('@ericblade/quagga2', () => ({
  default: { init: vi.fn(), start: vi.fn(), stop: vi.fn(), onDetected: vi.fn(), offDetected: vi.fn(), decodeSingle: vi.fn() },
}));
vi.mock('@/api/barcode', () => ({ lookupBarcode: vi.fn() }));

import { lookupBarcode } from '@/api/barcode';

// WEB-19: a lookup that answered after the panel was left put its product on
// the reset panel, so the next Scan opened on a stale result, not the camera.
describe('BarcodePanel late lookup', () => {
  beforeEach(() => {
    Object.defineProperty(navigator, 'mediaDevices', { value: { getUserMedia: vi.fn().mockRejectedValue(new Error('none')) }, configurable: true });
  });
  afterEach(() => vi.mocked(lookupBarcode).mockReset());

  it('drops a result that arrives after the panel was closed', async () => {
    let answer: (v: unknown) => void = () => {};
    vi.mocked(lookupBarcode).mockImplementation(() => new Promise((r) => { answer = r; }) as never);
    const onResult = vi.fn();
    const user = userEvent.setup();
    const { rerender } = render(<BarcodePanel isOpen onResult={onResult} onBack={() => {}} enabledMacros={[]} />);
    await user.click(screen.getByRole('radio', { name: 'Manual' }));
    await user.type(screen.getByPlaceholderText('Enter barcode number'), '3017620422003');
    await user.click(screen.getByRole('button', { name: 'Look up' }));
    expect(lookupBarcode).toHaveBeenCalledWith('3017620422003');

    rerender(<BarcodePanel isOpen={false} onResult={onResult} onBack={() => {}} enabledMacros={[]} />);
    await act(async () => {
      answer({ ok: true, name: 'Nutella', caloriesPer100g: 539, macrosPer100g: {}, servingSize: null, servingQuantity: null });
      await Promise.resolve();
    });
    rerender(<BarcodePanel isOpen onResult={onResult} onBack={() => {}} enabledMacros={[]} />);
    expect(screen.queryByText('Nutella')).toBeNull();
    expect(screen.queryByRole('button', { name: 'Add entry' })).toBeNull();
  });
});
