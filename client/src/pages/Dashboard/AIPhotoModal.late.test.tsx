import { act, render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { AIPhotoPanel } from './AIPhotoModal';

vi.mock('@/api/ai', () => ({ estimateCalories: vi.fn() }));
import { estimateCalories } from '@/api/ai';

// jsdom has no image decoding or canvas: just enough for the upload path.
class FakeImage {
  onload: (() => void) | null = null;
  onerror: (() => void) | null = null;
  width = 10;
  height = 10;
  set src(_v: string) {
    setTimeout(() => this.onload?.(), 0);
  }
}

// WEB-19: an estimate that answered after Back (the user meanwhile typed the
// food by hand) overwrote the form with the photo's result.
describe('AIPhotoPanel late estimate', () => {
  beforeEach(() => {
    Object.defineProperty(navigator, 'mediaDevices', { value: { getUserMedia: vi.fn().mockRejectedValue(new Error('none')) }, configurable: true });
    vi.stubGlobal('Image', FakeImage);
    URL.createObjectURL = vi.fn(() => 'blob:x');
    URL.revokeObjectURL = vi.fn();
    vi.spyOn(HTMLCanvasElement.prototype, 'getContext').mockReturnValue({ drawImage: () => {} } as never);
    vi.spyOn(HTMLCanvasElement.prototype, 'toDataURL').mockReturnValue('data:image/jpeg;base64,AA==');
  });
  afterEach(() => {
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it('drops an estimate that arrives after the panel was left', async () => {
    let answer: (v: unknown) => void = () => {};
    vi.mocked(estimateCalories).mockImplementation(() => new Promise((r) => { answer = r; }) as never);
    const onResult = vi.fn();
    const user = userEvent.setup();
    const props = { onResult, onBack: () => {}, enabledMacros: [], providerName: 'OpenAI', consented: true };
    const { rerender, container } = render(<AIPhotoPanel isOpen {...props} />);
    await user.click(screen.getByRole('radio', { name: 'Upload' }));
    const file = new File(['x'], 'food.jpg', { type: 'image/jpeg' });
    await user.upload(container.querySelector('input[type="file"]') as HTMLInputElement, file);
    await user.click(await screen.findByRole('button', { name: 'Estimate' }));
    expect(estimateCalories).toHaveBeenCalled();

    rerender(<AIPhotoPanel isOpen={false} {...props} />);
    await act(async () => {
      answer({ ok: true, calories: 450, food: 'Pizza', macros: {} });
      await Promise.resolve();
    });
    expect(onResult).not.toHaveBeenCalled();
  });

  it('still hands over an estimate while the panel is open', async () => {
    vi.mocked(estimateCalories).mockResolvedValue({ ok: true, calories: 450, food: 'Pizza', macros: {} } as never);
    const onResult = vi.fn();
    const user = userEvent.setup();
    const { container } = render(<AIPhotoPanel isOpen onResult={onResult} onBack={() => {}} enabledMacros={[]} providerName="OpenAI" consented />);
    await user.click(screen.getByRole('radio', { name: 'Upload' }));
    await user.upload(container.querySelector('input[type="file"]') as HTMLInputElement, new File(['x'], 'f.jpg', { type: 'image/jpeg' }));
    await user.click(await screen.findByRole('button', { name: 'Estimate' }));
    await vi.waitFor(() => expect(onResult).toHaveBeenCalledWith(expect.objectContaining({ calories: 450, name: 'Pizza' })));
  });
});
