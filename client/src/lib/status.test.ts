import { describe, expect, it } from 'vitest';
import { DOT_CLASS, STATUS_BAR, STATUS_STROKE, STATUS_TEXT, toStatus, type Status } from './status';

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
    expect(DOT_CLASS.over).toContain('bg-hatch');
  });
});
