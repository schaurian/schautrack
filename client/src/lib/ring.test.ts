import { describe, it, expect } from 'vitest';
import { ringProgress, ringStroke } from './ring';

describe('ringProgress', () => {
  it('computes percent toward goal', () => expect(ringProgress(50, 200)).toBe(25));
  it('caps at 100', () => expect(ringProgress(300, 200)).toBe(100));
  it('is 100 (full neutral ring) with no goal', () => expect(ringProgress(50, null)).toBe(100));
  it('is 100 with goal 0 (avoid div-by-zero)', () => expect(ringProgress(50, 0)).toBe(100));
  it('is 0 for zero value with goal', () => expect(ringProgress(0, 200)).toBe(0));
});

describe('ringStroke', () => {
  it('draws success solid in the success colour', () =>
    expect(ringStroke('macro-stat--success')).toEqual({ stroke: 'var(--success)' }));
  it('dashes warning in the warning colour', () =>
    expect(ringStroke('macro-stat--warning')).toEqual({ stroke: 'var(--warning)', dasharray: '6 4' }));
  it('uses destructive for danger', () =>
    expect(ringStroke('macro-stat--danger')).toEqual({ stroke: 'var(--destructive)' }));
  it('is muted without a status', () =>
    expect(ringStroke('')).toEqual({ stroke: 'var(--muted-foreground)' }));
  it('takes the macro colour without a status', () =>
    expect(ringStroke('', 'protein')).toEqual({ stroke: 'var(--macro-protein)' }));
  it('lets a status win over the macro colour', () =>
    expect(ringStroke('macro-stat--danger', 'protein')).toEqual({ stroke: 'var(--destructive)' }));
});
