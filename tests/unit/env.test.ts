import { describe, expect, it } from 'vitest';
import { buildChildEnv, looksSecretName } from '../../src/security/env.js';

const parent = {
  PATH: '/usr/bin',
  HOME: '/home/u',
  TERM: 'xterm',
  LC_ALL: 'C',
  ANTHROPIC_API_KEY: 'test-value-should-not-pass',
  CLAUDE_CODE_OAUTH_TOKEN: 'tok',
  CLAUDE_CONFIG_DIR: '/somewhere/else',
  AWS_SECRET_ACCESS_KEY: 'aws',
  GITHUB_TOKEN: 'ghp_x',
  MY_APP_SETTING: 'value',
  SSH_AUTH_SOCK: '/tmp/agent.sock',
};

describe('child environment', () => {
  it('strict mode passes only the allowlist and sets CLAUDE_CONFIG_DIR', () => {
    const { env, withheld } = buildChildEnv(parent, {
      mode: 'strict',
      restricted: true,
      passthrough: [],
      set: { CLAUDE_CONFIG_DIR: '/p' },
    });
    expect(env.PATH).toBe('/usr/bin');
    expect(env.LC_ALL).toBe('C');
    expect(env.SSH_AUTH_SOCK).toBe('/tmp/agent.sock');
    expect(env.CLAUDE_CONFIG_DIR).toBe('/p');
    expect(env.ANTHROPIC_API_KEY).toBeUndefined();
    expect(env.GITHUB_TOKEN).toBeUndefined();
    expect(env.MY_APP_SETTING).toBeUndefined();
    expect(withheld).toContain('ANTHROPIC_API_KEY');
    // values never appear in the withheld list
    expect(JSON.stringify(withheld)).not.toContain('should-not-pass');
  });

  it('strict mode refuses secret-looking passthrough names from config', () => {
    const { env } = buildChildEnv(parent, {
      mode: 'strict',
      restricted: true,
      passthrough: ['GITHUB_TOKEN', 'MY_APP_SETTING'],
      set: {},
    });
    expect(env.GITHUB_TOKEN).toBeUndefined();
    expect(env.MY_APP_SETTING).toBe('value');
  });

  it('standard mode inherits but drops secrets and auth overrides', () => {
    const { env } = buildChildEnv(parent, {
      mode: 'standard',
      restricted: false,
      passthrough: [],
      set: { CLAUDE_CONFIG_DIR: '/p' },
    });
    expect(env.MY_APP_SETTING).toBe('value');
    expect(env.AWS_SECRET_ACCESS_KEY).toBeUndefined();
    expect(env.ANTHROPIC_API_KEY).toBeUndefined();
    expect(env.CLAUDE_CODE_OAUTH_TOKEN).toBeUndefined();
    expect(env.CLAUDE_CONFIG_DIR).toBe('/p');
  });

  it('standard mode can opt a secret name in explicitly, but never auth overrides', () => {
    const { env } = buildChildEnv(parent, {
      mode: 'standard',
      restricted: false,
      passthrough: ['GITHUB_TOKEN', 'ANTHROPIC_API_KEY'],
      set: {},
    });
    expect(env.GITHUB_TOKEN).toBe('ghp_x');
    expect(env.ANTHROPIC_API_KEY).toBeUndefined();
  });

  it('classifies secret names', () => {
    expect(looksSecretName('NPM_TOKEN')).toBe(true);
    expect(looksSecretName('DB_PASSWORD')).toBe(true);
    expect(looksSecretName('EDITOR')).toBe(false);
  });
});
