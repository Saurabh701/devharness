import { describe, expect, it } from 'vitest';
import { parseConfig, serializeConfig } from '../../src/config/config.js';
import { defaultConfig } from '../../src/config/schema.js';

const base = `version: 1\n`;

describe('configuration schema', () => {
  it('defaults to STRICT with every protection on', () => {
    const c = parseConfig(base);
    expect(c.security.mode).toBe('strict');
    expect(c.security.restricted_environment).toBe(true);
    expect(c.preferences.auto_switch_on_usage_limit).toBe(false);
    expect(c.preferences.selection_mode).toBe('manual');
  });

  it('accepts the documented example', () => {
    const c = parseConfig(`
version: 1
accounts:
  - id: personal
    name: Personal Claude Account
    priority: 1
    enabled: true
  - id: secondary
    name: Secondary Claude Account
    priority: 2
    enabled: true
preferences:
  default_account: personal
  selection_mode: manual
  shared_context: true
  preserve_sessions: true
  auto_switch_on_usage_limit: false
security:
  mode: strict
  canary_detection: true
  integrity_monitoring: true
  audit_logging: true
  restricted_environment: true
storage:
  directory: ~/.devharness
  database: data/devharness.db
`);
    expect(c.accounts).toHaveLength(2);
  });

  const rejected: [string, string][] = [
    ['auto switching', 'preferences:\n  auto_switch_on_usage_limit: true\n'],
    ['automatic selection', 'preferences:\n  selection_mode: auto\n'],
    ['disabled audit', 'security:\n  audit_logging: false\n'],
    ['disabled integrity', 'security:\n  integrity_monitoring: false\n'],
    [
      'strict without restricted env',
      'security:\n  mode: strict\n  restricted_environment: false\n',
    ],
    ['strict without canaries', 'security:\n  mode: strict\n  canary_detection: false\n'],
    ['unknown keys', 'telemetry: true\n'],
    ['database path escape', 'storage:\n  database: ../../etc/x.db\n'],
    ['bad account id', 'accounts:\n  - id: "../evil"\n    name: x\n'],
    ['duplicate accounts', 'accounts:\n  - {id: a, name: a}\n  - {id: a, name: b}\n'],
    ['dangling default', 'preferences:\n  default_account: ghost\n'],
    ['bad env name', 'security:\n  env_passthrough: ["A=B"]\n'],
  ];
  for (const [name, yaml] of rejected) {
    it(`rejects ${name}`, () => {
      expect(() => parseConfig(base + yaml)).toThrow(/failed validation/);
    });
  }

  it('allows relaxing environment restriction only in STANDARD mode', () => {
    const c = parseConfig(base + 'security:\n  mode: standard\n  restricted_environment: false\n');
    expect(c.security.restricted_environment).toBe(false);
  });

  it('rejects invalid YAML clearly', () => {
    expect(() => parseConfig('version: [1')).toThrow(/not valid YAML/);
  });

  it('round-trips', () => {
    const c = defaultConfig();
    expect(parseConfig(serializeConfig(c))).toEqual(c);
  });
});
