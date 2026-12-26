import type { ToasterProps } from 'sonner';

/**
 * Where toasts appear. Below lg: bottom-centre, lifted well clear of the tab bar
 * (4.5rem) so an Undo toast never lands on it (mobile-shell spec); Add food
 * lives in the Today header, not over the page. At lg there is no tab bar, and that same
 * 8.5rem lift put a toast in the middle of the page, over the cards: there it
 * goes to the bottom-right corner, off the content and away from the header's
 * Add food button (desktop-shell spec).
 */
export function toasterPlacement(isDesktop: boolean): Pick<ToasterProps, 'position' | 'offset' | 'mobileOffset'> {
  if (isDesktop) return { position: 'bottom-right', offset: { bottom: '1.5rem', right: '1.5rem' } };
  const lift = { bottom: 'calc(8.5rem + env(safe-area-inset-bottom))' };
  return { position: 'bottom-center', offset: lift, mobileOffset: lift };
}

/**
 * sonner draws its toaster at z-index 999999999, over every dialog and menu.
 * A menu the user has open is what they are acting on, so it goes one above:
 * the entry menu's Delete was under the "Entry tracked" toast on a phone.
 * (Tailwind needs the literal class; tailwind-merge drops the menu's z-50.)
 */
export const ABOVE_TOASTS = 'z-[1000000000]';
