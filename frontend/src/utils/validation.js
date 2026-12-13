export function validateEmail(email) {
  const trimmed = (email || '').trim();
  if (!trimmed) return 'Email address is required.';
  if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(trimmed)) {
    return 'Enter a valid email address (e.g. analyst@org.com).';
  }
  return '';
}

export function evaluatePasswordStrength(password) {
  const raw = password || '';
  const checks = {
    length: raw.length >= 8,
    upper: /[A-Z]/.test(raw),
    number: /\d/.test(raw),
    symbol: /[^A-Za-z0-9]/.test(raw),
  };
  const score = Object.values(checks).filter(Boolean).length;
  const labels = ['Too weak', 'Weak', 'Fair', 'Good', 'Strong'];
  return {
    score,
    label: labels[score],
    checks,
  };
}

export function validateRegistration({ email, password, confirmPassword }) {
  const errors = {};
  const emailErr = validateEmail(email);
  if (emailErr) errors.email = emailErr;

  if (!password || password.length < 8) {
    errors.password = 'Password must be at least 8 characters.';
  } else {
    const strength = evaluatePasswordStrength(password);
    if (strength.score < 3) {
      errors.password = 'Include uppercase, number, or special character for stronger security.';
    }
  }

  if (confirmPassword !== password) {
    errors.confirmPassword = 'Passwords do not match.';
  }

  return {
    valid: Object.keys(errors).length === 0,
    errors,
  };
}

export function validateIpAddress(ip) {
  const trimmed = (ip || '').trim();
  if (!trimmed) return 'IP address is required.';
  const ipv4 = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;
  const ipv6 = /^[0-9a-fA-F:]{2,39}$/;
  if (!ipv4.test(trimmed) && !ipv6.test(trimmed)) {
    return 'Enter a valid IPv4 or IPv6 address.';
  }
  return '';
}
