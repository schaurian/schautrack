import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import i18n from '@/i18n';
import type { User } from '@/types';
import { savePreferences } from '@/api/settings';
import PreferencesSettings from './PreferencesSettings';

vi.mock('@/api/settings', () => ({ savePreferences: vi.fn(async () => ({ ok: true })) }));

const user = (over: Partial<User> = {}) => ({
  timezone: 'Europe/Berlin', weightUnit: 'kg', language: null, weekStart: null, ...over,
}) as unknown as User;

const trigger = () => screen.getByTestId('pref-week-start');

describe('PreferencesSettings first day of the week', () => {
  beforeAll(() => {
    // Radix Select scrolls the chosen option into view; jsdom has no layout.
    Element.prototype.scrollIntoView ??= () => {};
  });
  afterEach(async () => {
    vi.mocked(savePreferences).mockClear();
    await i18n.changeLanguage('en');
  });

  it('is labelled, and Automatic names the day it resolves to', () => {
    // jsdom's navigator.language is en-US: Sunday.
    render(<PreferencesSettings user={user()} timezones={['Europe/Berlin']} onSave={() => {}} />);
    expect(screen.getByLabelText('First day of the week')).toBe(trigger());
    expect(trigger()).toHaveTextContent('Automatic (Sunday)');
  });

  it("names Automatic's day from a picked app language the browser does not speak", () => {
    render(<PreferencesSettings user={user({ language: 'de' })} timezones={['Europe/Berlin']} onSave={() => {}} />);
    expect(trigger()).toHaveTextContent('Automatic (Monday)');
  });

  it('shows a stored choice', () => {
    render(<PreferencesSettings user={user({ weekStart: 'saturday' })} timezones={['Europe/Berlin']} onSave={() => {}} />);
    expect(trigger()).toHaveTextContent('Saturday');
  });

  it('saves a picked day with the other preferences, and Automatic as ""', async () => {
    const onSave = vi.fn();
    render(<PreferencesSettings user={user()} timezones={['Europe/Berlin']} onSave={onSave} />);
    await userEvent.click(trigger());
    await userEvent.click(await screen.findByRole('option', { name: 'Monday' }));
    await waitFor(() => expect(savePreferences).toHaveBeenCalledWith({ weight_unit: 'kg', timezone: 'Europe/Berlin', language: '', week_start: 'monday' }), { timeout: 3000 });
    expect(onSave).toHaveBeenCalled();

    await userEvent.click(trigger());
    await userEvent.click(await screen.findByRole('option', { name: 'Automatic (Sunday)' }));
    await waitFor(() => expect(savePreferences).toHaveBeenLastCalledWith(expect.objectContaining({ week_start: '' })), { timeout: 3000 });
  });
});
