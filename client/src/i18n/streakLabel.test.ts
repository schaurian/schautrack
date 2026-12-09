import { describe, expect, it } from 'vitest';
import i18n from '@/i18n';

// Design review r1 #22: the todo streak chip said "30d", which reads as a
// duration or a deadline. It says what it counts.
describe('todo streak label', () => {
  it('names the streak in English', () => {
    expect(i18n.t('todos.streakDays', { ns: 'dashboard', count: 30, lng: 'en' })).toBe('30-day streak');
  });

  it('names the streak in German, singular and plural', async () => {
    await i18n.changeLanguage('de');
    expect(i18n.t('todos.streakDays', { ns: 'dashboard', count: 1, lng: 'de' })).toBe('1 Tag in Folge');
    expect(i18n.t('todos.streakDays', { ns: 'dashboard', count: 30, lng: 'de' })).toBe('30 Tage in Folge');
    await i18n.changeLanguage('en');
  });
});
