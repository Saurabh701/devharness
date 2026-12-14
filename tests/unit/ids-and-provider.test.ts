import { describe, expect, it } from 'vitest';
import { assertSlug, slugify } from '../../src/util/ids.js';
import { ClaudeCodeProvider, parseAuthStatus } from '../../src/providers/claude-code.js';

describe('identifiers', () => {
  it('accepts slugs and rejects traversal / injection', () => {
    expect(assertSlug('my-project_2', 'x')).toBe('my-project_2');
    for (const bad of [
      '',
      '../x',
      'a/b',
      'UPPER',
      '-flag',
      'a..b',
      'a b',
      'x'.repeat(65),
      'a;rm -rf',
    ]) {
      expect(() => assertSlug(bad, 'x')).toThrow();
    }
  });
  it('slugifies directory names', () => {
    expect(slugify('My Project (2026)')).toBe('my-project-2026');
    expect(slugify('...')).toBe('project');
  });
});

describe('Claude Code provider', () => {
  const p = new ClaudeCodeProvider();

  it('surfaces only safe auth status fields', () => {
    const st = parseAuthStatus(
      JSON.stringify({
        loggedIn: true,
        authMethod: 'claude.ai',
        email: 'a@b.c',
        orgName: 'Org',
        accessToken: 'sk-ant-oat01-xxx',
        subscriptionType: 'max',
      }),
    );
    expect(st).toEqual({
      loggedIn: true,
      authMethod: 'claude.ai',
      apiProvider: null,
      subscriptionType: 'max',
      loginExpiresAt: null,
      error: null,
    });
    expect(JSON.stringify(st)).not.toMatch(/a@b\.c|Org|sk-ant/);
  });

  it('handles garbage status output', () => {
    expect(parseAuthStatus('not json').error).toBeTruthy();
  });

  it('builds argument arrays with an end-of-options marker before the prompt', () => {
    const args = p.sessionArgs({
      nativeSessionId: '123e4567-e89b-42d3-a456-426614174000',
      isolateProjectSettings: true,
      initialPrompt: '--dangerously-skip-permissions',
      addDirs: ['/x/.devharness'],
    });
    expect(args).toEqual([
      '--session-id',
      '123e4567-e89b-42d3-a456-426614174000',
      '--setting-sources',
      'user',
      '--add-dir',
      '/x/.devharness',
      '--',
      '--dangerously-skip-permissions',
    ]);
  });

  it('rejects malformed session ids (argument injection)', () => {
    expect(() =>
      p.sessionArgs({ resumeNativeSessionId: '--print', isolateProjectSettings: false }),
    ).toThrow();
    expect(() =>
      p.sessionArgs({ nativeSessionId: 'abc; rm -rf /', isolateProjectSettings: false }),
    ).toThrow();
  });

  it('detects usage-limit endings (report only)', () => {
    expect(
      p.detectUsageLimit("You've reached your usage limit. Your limit will reset at 5pm"),
    ).toBe(true);
    expect(p.detectUsageLimit('All tests passed')).toBe(false);
  });
});
