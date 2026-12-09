import { render, screen } from '@testing-library/react';
import { afterEach, describe, expect, it } from 'vitest';
import i18n from '@/i18n';
import { Ring } from './Ring';

// Design review r1 P3: "870 /3157" read as one run of digits; the goal is
// grouped in the UI locale and set off by a spaced slash.
describe('Ring', () => {
  afterEach(async () => {
    await i18n.changeLanguage('en');
  });

  it('groups the value and the goal and spaces the slash', () => {
    render(<Ring value={2150} goal={3157} unit="kcal" label="Calories" status={{ statusClass: '', statusText: '' }} size={120} />);
    expect(screen.getByText('2,150')).toBeInTheDocument();
    expect(screen.getByText('/ 3,157')).toBeInTheDocument();
  });

  it('follows the UI language and keeps a non-kcal unit', async () => {
    await i18n.changeLanguage('de');
    render(<Ring value={1200} goal={1500} unit="g" label="Protein" status={{ statusClass: '', statusText: '' }} />);
    expect(screen.getByText('1.200')).toBeInTheDocument();
    expect(screen.getByText('/ 1.500g')).toBeInTheDocument();
  });
});
