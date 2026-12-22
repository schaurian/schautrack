import { act, renderHook } from '@testing-library/react';
import type { ReactNode } from 'react';
import { MemoryRouter, useLocation } from 'react-router';
import { describe, expect, it } from 'vitest';
import { useDashboardParams } from './useDashboardParams';

const TODAY = '2026-12-06';
const SELF = 1;
const LINKED = 7;

function setup(url: string) {
  let search = '';
  const wrapper = ({ children }: { children: ReactNode }) => <MemoryRouter initialEntries={[url]}>{children}</MemoryRouter>;
  const { result } = renderHook(
    () => {
      search = useLocation().search;
      return useDashboardParams(TODAY, SELF, [SELF, LINKED]);
    },
    { wrapper },
  );
  return { result, search: () => new URLSearchParams(search) };
}

describe('useDashboardParams', () => {
  it('falls back to today for an impossible date', () => {
    expect(setup('/dashboard?date=2026-02-30').result.current.date).toBe(TODAY);
  });

  it('falls back to today for a malformed date', () => {
    expect(setup('/dashboard?date=12/01/2026').result.current.date).toBe(TODAY);
  });

  it('takes a real date from the URL', () => {
    expect(setup('/dashboard?date=2026-12-01').result.current.date).toBe('2026-12-01');
  });

  it('pulls a future date on your own view back to today', () => {
    expect(setup('/dashboard?date=2026-12-09').result.current.date).toBe(TODAY);
  });

  it("keeps a linked user's day ahead of yours (their today can be)", () => {
    expect(setup(`/dashboard?date=2026-12-07&user=${LINKED}`).result.current.date).toBe('2026-12-07');
  });

  it('ignores a user who is not linked and stays on self', () => {
    const { result } = setup('/dashboard?user=999');
    expect(result.current.userId).toBe(SELF);
    expect(result.current.isSelf).toBe(true);
  });

  it.each(['abc', '1.5', '', '-7', '7abc'])('treats ?user=%s as self', (raw) => {
    const { result } = setup(`/dashboard?user=${raw}`);
    expect(result.current.userId).toBe(SELF);
    expect(result.current.isSelf).toBe(true);
  });

  it('opens a linked user from the URL', () => {
    const { result } = setup(`/dashboard?user=${LINKED}`);
    expect(result.current.userId).toBe(LINKED);
    expect(result.current.isSelf).toBe(false);
  });

  it('has no user until self is known, even with a linked id in the URL', () => {
    const wrapper = ({ children }: { children: ReactNode }) => (
      <MemoryRouter initialEntries={[`/dashboard?user=${LINKED}`]}>{children}</MemoryRouter>
    );
    const { result } = renderHook(() => useDashboardParams(undefined, undefined, []), { wrapper });
    expect(result.current.userId).toBeUndefined();
    expect(result.current.date).toBe('');
  });

  it('drops ?date from the URL when today is picked', () => {
    const { result, search } = setup('/dashboard?date=2026-12-01');
    act(() => result.current.setDate(TODAY));
    expect(search().has('date')).toBe(false);
    expect(result.current.date).toBe(TODAY);
  });

  it('keeps ?date when switching back to self', () => {
    const { result, search } = setup(`/dashboard?date=2026-12-01&user=${LINKED}`);
    act(() => result.current.setUser(SELF));
    expect(search().get('date')).toBe('2026-12-01');
    expect(search().has('user')).toBe(false);
    expect(result.current.isSelf).toBe(true);
  });

  it('sets user and date together from one day-dot click', () => {
    const { result, search } = setup('/dashboard');
    act(() => result.current.setView(LINKED, '2026-12-02'));
    expect(search().get('user')).toBe(String(LINKED));
    expect(search().get('date')).toBe('2026-12-02');
    expect(result.current.userId).toBe(LINKED);
    expect(result.current.date).toBe('2026-12-02');
  });
});
