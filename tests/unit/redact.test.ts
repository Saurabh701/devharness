import { describe, expect, it } from 'vitest';
import { findSecrets, redact, redactValue, REDACTED } from '../../src/security/redact.js';

describe('secret redaction', () => {
  const samples: [string, string][] = [
    ['anthropic', 'key ' + 'sk-ant-' + 'api03-' + 'AbCdEfGhIjKlMnOpQrStUvWx1234567890'],
    ['github', 'token ' + 'gh' + 'p_' + 'abcdefghijklmnopqrstuvwxyz0123456789'],
    ['github pat', 'github' + '_pat_' + '11ABCDEFG0123456789_abcdefghijklmnopqrstuvwxyz'],
    ['aws', 'AKIA' + 'IOSFODNN7EXAMPLE'],
    ['slack', 'xo' + 'xb-' + '123456789012-abcdefghijkl'],
    [
      'jwt',
      [
        'eyJhbGciOiJIUzI1NiJ9',
        'eyJzdWIiOiIxMjM0NTY3ODkwIn0',
        'dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U',
      ].join('.'),
    ],
    ['bearer', 'Authorization: Bearer abcdefghijklmnopqrstuvwxyz123456'],
    ['url creds', 'postgres://admin:hunter2secret@db.example.com/app'],
    ['assignment', 'DATABASE_PASSWORD=correcthorsebattery'],
    ['json', '"api_key": "abcd1234efgh5678"'],
    [
      'private key',
      '-----BEGIN OPENSSH ' +
        'PRIVATE KEY-----\nAAAAB3NzaC1yc2E\n-----END OPENSSH ' +
        'PRIVATE KEY-----',
    ],
  ];
  for (const [name, text] of samples) {
    it(`redacts ${name}`, () => {
      const out = redact(text);
      expect(out).toContain(REDACTED);
      expect(findSecrets(text).length).toBeGreaterThan(0);
    });
  }

  it('keeps ordinary text intact', () => {
    const t = 'Refactor the session supervisor; tests pass (42/42). See docs/ARCHITECTURE.md.';
    expect(redact(t)).toBe(t);
    expect(findSecrets(t)).toEqual([]);
  });

  it('never leaks the secret value in redacted assignment', () => {
    const out = redact('export GITHUB_TOKEN=' + 'gh' + 's_supersecretvalue1234567890');
    expect(out).not.toContain('supersecretvalue');
  });

  it('deep-redacts objects and drops sensitive keys', () => {
    const v = redactValue({
      user: 'a',
      password: 'p@ss',
      nested: { note: 'sk-ant-' + 'api03-zzzzzzzzzzzzzzzzzzzz' },
    }) as Record<string, unknown>;
    expect(v.password).toBe(REDACTED);
    expect(JSON.stringify(v)).not.toContain('zzzzzzzz');
  });
});
