import type { ToasterProps } from 'sonner';

/**
 * Where toasts appear. Below lg: bottom-centre, clear of the Add food FAB that
 * sits above the tab bar (4.5rem + 3.5rem), so an Undo toast never lands on it
 * (mobile-shell spec). At lg there is no tab bar and no FAB, and that same
 * 8.5rem lift put a toast in the middle of the page, over the cards: there it
 * goes to the bottom-right corner, off the content and away from the header's
 * Add food button (desktop-shell spec).
 */
export function toasterPlacement(isDesktop: boolean): Pick<ToasterProps, 'position' | 'offset' | 'mobileOffset'> {
  if (isDesktop) return { position: 'bottom-right', offset: { bottom: '1.5rem', right: '1.5rem' } };
  const lift = { bottom: 'calc(8.5rem + env(safe-area-inset-bottom))' };
  return { position: 'bottom-center', offset: lift, mobileOffset: lift };
}
