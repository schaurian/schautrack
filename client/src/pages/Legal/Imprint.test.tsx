import { describe, it, expect } from 'vitest';
import { render, screen, fireEvent } from '@testing-library/react';
import Imprint from './Imprint';

describe('Imprint', () => {
  it('shows the address images while the address SVG loads', () => {
    const { container } = render(<Imprint />);
    expect(container.querySelectorAll('img[src="/imprint/address.svg"]')).toHaveLength(2);
    expect(container.querySelectorAll('img[src="/imprint/email.svg"]')).toHaveLength(1);
  });

  it('hides the address and its section when no address is configured (404)', () => {
    const { container } = render(<Imprint />);
    const sections = container.querySelectorAll('h2').length;
    fireEvent.error(container.querySelector('img[src="/imprint/address.svg"]')!);
    expect(container.querySelectorAll('img[src="/imprint/address.svg"]')).toHaveLength(0);
    // The email stays, and the "responsible for content" block (address only) goes.
    expect(container.querySelectorAll('img[src="/imprint/email.svg"]')).toHaveLength(1);
    expect(container.querySelectorAll('h2')).toHaveLength(sections - 1);
    expect(screen.queryByRole('img', { name: /address/i })).toBeNull();
  });
});
