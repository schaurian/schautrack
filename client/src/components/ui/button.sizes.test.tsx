import { describe, expect, it } from 'vitest';
import { render, screen } from '@testing-library/react';
import { Button } from './button';

// Below lg every control is at least 44px (h-11 / size-11); the lg: variants
// shrink them back for pointer devices. A regression here fails the touch-target
// rule silently: nothing else renders a button at mobile width in unit tests.
describe('Button sizes', () => {
  it('default is 44px tall below lg', () => {
    render(<Button>Save</Button>);
    expect(screen.getByRole('button', { name: 'Save' }).className.split(/\s+/)).toContain('h-11');
  });

  it('icon is 44px square below lg', () => {
    render(<Button size="icon" aria-label="Close" />);
    expect(screen.getByRole('button', { name: 'Close' }).className.split(/\s+/)).toContain('size-11');
  });
});
