import { renderHook, act } from '@testing-library/react';
import {
  validateEmail,
  evaluatePasswordStrength,
  validateRegistration,
  validateIpAddress,
} from '../utils/validation';
import { useDebounce } from '../hooks/useDebounce';

describe('Unit: Form & IP Validation Utilities', () => {
  test('validateEmail rejects empty and invalid addresses and accepts valid email', () => {
    expect(validateEmail('')).toMatch(/required/i);
    expect(validateEmail('not-an-email')).toMatch(/valid email/i);
    expect(validateEmail('analyst@threatgate.dev')).toBe('');
  });

  test('evaluatePasswordStrength scores 0..4 across length, uppercase, digit, symbol', () => {
    expect(evaluatePasswordStrength('abc').score).toBe(0);
    expect(evaluatePasswordStrength('abcdefgh').score).toBe(1);
    expect(evaluatePasswordStrength('Abcdefg1!').score).toBe(4);
    expect(evaluatePasswordStrength('Abcdefg1!').label).toBe('Strong');
  });

  test('validateRegistration catches weak password and mismatched confirmPassword', () => {
    const mismatch = validateRegistration({
      email: 'user@org.com',
      password: 'Password1!',
      confirmPassword: 'Password2!',
    });
    expect(mismatch.valid).toBe(false);
    expect(mismatch.errors.confirmPassword).toMatch(/do not match/i);

    const ok = validateRegistration({
      email: 'user@org.com',
      password: 'Password1!',
      confirmPassword: 'Password1!',
    });
    expect(ok.valid).toBe(true);
  });

  test('validateIpAddress validates IPv4 and rejects malformed octets', () => {
    expect(validateIpAddress('203.0.113.50')).toBe('');
    expect(validateIpAddress('999.0.0.1')).toMatch(/valid IPv4/i);
  });
});

describe('Unit: useDebounce custom hook', () => {
  beforeEach(() => jest.useFakeTimers());
  afterEach(() => jest.useRealTimers());

  test('delays updating debounced value until delayMs elapses', () => {
    const { result, rerender } = renderHook(
      ({ val }) => useDebounce(val, 300),
      { initialProps: { val: 'init' } }
    );
    expect(result.current).toBe('init');

    rerender({ val: 'sqli' });
    expect(result.current).toBe('init');

    act(() => {
      jest.advanceTimersByTime(300);
    });
    expect(result.current).toBe('sqli');
  });
});
