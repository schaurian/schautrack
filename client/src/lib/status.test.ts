import { describe, expect, it } from 'vitest';
import { DOT_CLASS, MACRO_STROKE, MACRO_SWATCH, MACRO_TEXT, STATUS_BAR, STATUS_STROKE, STATUS_TEXT, toStatus, type Status } from './status';

const ALL: Status[] = ['success', 'warning', 'danger', 'none'];

describe('status encoding', () => {
  it('maps every status in every table', () => {
    for (const s of ALL) {
      expect(STATUS_BAR[s]).toBeTruthy();
      expect(STATUS_TEXT[s]).toBeTruthy();
      expect(STATUS_STROKE[s].stroke).toMatch(/^var\(--/);
    }
  });

  it('reads the server status classes', () => {
    expect(toStatus('macro-stat--success')).toBe('success');
    expect(toStatus('macro-stat--warning')).toBe('warning');
    expect(toStatus('macro-stat--danger')).toBe('danger');
    expect(toStatus('')).toBe('none');
    expect(toStatus('nope')).toBe('none');
  });

  it('uses red only for danger', () => {
    for (const s of ALL) {
      const red = [STATUS_BAR[s], STATUS_TEXT[s], STATUS_STROKE[s].stroke].some((v) => v.includes('destructive'));
      expect(red).toBe(s === 'danger');
    }
    expect(STATUS_STROKE.warning.dasharray).toBe('6 4');
    expect(DOT_CLASS.over_threshold).toBe('bg-destructive');
    expect(DOT_CLASS.over).toBe('bg-warning');
  });

  it('gives each status its own hue', () => {
    expect(STATUS_BAR).toEqual({ success: 'bg-success', warning: 'bg-warning', danger: 'bg-destructive', none: 'bg-muted-foreground' });
    expect(STATUS_TEXT.success).toBe('text-success');
    expect(STATUS_TEXT.warning).toBe('text-warning');
    expect(DOT_CLASS.under).toBe('bg-success');
  });

  it('gives each macro a distinct colour token', () => {
    const keys = ['kcal', 'protein', 'carbs', 'fat', 'fiber', 'sugar'];
    expect(Object.keys(MACRO_SWATCH).sort()).toEqual([...keys].sort());
    for (const k of keys) {
      expect(MACRO_SWATCH[k]).toBe(`bg-macro-${k}`);
      expect(MACRO_STROKE[k]).toBe(`var(--macro-${k})`);
      expect(MACRO_TEXT[k]).toBe(`text-macro-${k}`);
    }
  });
});
