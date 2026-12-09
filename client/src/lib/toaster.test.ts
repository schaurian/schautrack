import { describe, expect, it } from 'vitest';
import { toasterPlacement } from './toaster';

describe('toasterPlacement', () => {
  it('lifts toasts above the tab bar and FAB below lg', () => {
    const p = toasterPlacement(false);
    expect(p.position).toBe('bottom-center');
    expect(p.mobileOffset).toEqual({ bottom: 'calc(8.5rem + env(safe-area-inset-bottom))' });
    expect(p.offset).toEqual({ bottom: 'calc(8.5rem + env(safe-area-inset-bottom))' });
  });

  it('puts toasts in the bottom-right corner at lg, not over the page content', () => {
    const p = toasterPlacement(true);
    expect(p.position).toBe('bottom-right');
    expect(p.offset).toEqual({ bottom: '1.5rem', right: '1.5rem' });
  });
});
