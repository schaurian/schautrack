import { describe, expect, it } from 'vitest';
import { parseDecimalInput } from './decimal';

describe('parseDecimalInput', () => {
  it('reads a decimal comma as a decimal point, not as the end of the number', () => {
    expect(parseDecimalInput('80,5')).toBe(80.5);
    expect(parseDecimalInput('80.5')).toBe(80.5);
    expect(parseDecimalInput(' 72 ')).toBe(72);
  });

  it('is null for an empty field or something that is not one number', () => {
    for (const raw of ['', '   ', 'abc', '1.2.3', '80,5,1', '12kg', '1234567890123']) {
      expect(parseDecimalInput(raw)).toBeNull();
    }
  });
});
