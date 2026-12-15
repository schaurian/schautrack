import { render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { SettingsCard, SettingsSection } from './SettingsSection';

// Design review r1, P3: a section heading starts at the card's left edge.
describe('SettingsSection', () => {
  it('sets its heading flush with the cards, with no horizontal inset', () => {
    render(<SettingsSection id="x" title="Security"><SettingsCard title="Password" /></SettingsSection>);
    const header = screen.getByTestId('settings-section-header');
    expect(header).toContainElement(screen.getByRole('heading', { name: 'Security' }));
    expect(header.className).not.toMatch(/(^|\s)(px|pl|ps|mx|ml)-/);
  });
});
