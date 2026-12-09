import { fireEvent, render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { ConsentNotice } from './ConsentNotice';

describe('ConsentNotice', () => {
  it('keeps the legal citation out of the line everyone reads', () => {
    render(<ConsentNotice />);
    expect(screen.getByTestId('consent-notice').textContent).not.toMatch(/Art\.|GDPR/);
  });

  it('shows the legal basis behind "Why we ask"', () => {
    render(<ConsentNotice />);
    const why = screen.getByRole('button', { name: 'Why we ask' });
    expect(why).toHaveAttribute('aria-expanded', 'false');
    fireEvent.click(why);
    expect(why).toHaveAttribute('aria-expanded', 'true');
    expect(screen.getByText(/Art\.\s?9\(2\)\(a\) GDPR/)).toBeInTheDocument();
  });
});
