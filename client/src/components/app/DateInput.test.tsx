import { fireEvent, render, screen } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import i18n from '@/i18n';
import { DateInput } from './DateInput';

// Design review r1 P3: a date field reads "Dec 9, 2026" like the apps, not
// the browser's "12/09/2026", and a click opens the calendar.
describe('DateInput', () => {
  afterEach(async () => {
    await i18n.changeLanguage('en');
    vi.restoreAllMocks();
  });

  it('shows the day in the UI language over a native date input that keeps the ISO value', async () => {
    const onChange = vi.fn();
    render(<DateInput aria-label="Entry date" value="2026-12-09" onChange={onChange} />);
    const input = screen.getByLabelText('Entry date') as HTMLInputElement;
    expect(input.type).toBe('date');
    expect(input.value).toBe('2026-12-09');
    expect(input).toHaveClass('text-transparent', 'focus:text-foreground');
    const label = screen.getByTestId('date-input-label');
    expect(label).toHaveTextContent('Dec 9, 2026');
    expect(label).toHaveAttribute('aria-hidden', 'true');
    expect(label).toHaveClass('peer-focus:hidden');
    fireEvent.change(input, { target: { value: '2026-12-01' } });
    expect(onChange).toHaveBeenCalled();
    await i18n.changeLanguage('de');
    render(<DateInput aria-label="Datum" value="2026-12-09" onChange={() => {}} />);
    expect(screen.getAllByTestId('date-input-label')[1]).toHaveTextContent('9. Dez. 2026');
  });

  it('opens the calendar on a click anywhere in the field', () => {
    const showPicker = vi.fn();
    Object.defineProperty(HTMLInputElement.prototype, 'showPicker', { value: showPicker, configurable: true });
    render(<DateInput aria-label="Entry date" value="" onChange={() => {}} />);
    fireEvent.click(screen.getByLabelText('Entry date'));
    expect(showPicker).toHaveBeenCalledTimes(1);
    // Empty: the native field shows, nothing is laid over it.
    expect(screen.queryByTestId('date-input-label')).not.toBeInTheDocument();
    expect(screen.getByLabelText('Entry date')).not.toHaveClass('text-transparent');
  });
});
