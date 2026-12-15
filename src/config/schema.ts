import { z } from 'zod';
import { SLUG_RE } from '../util/ids.js';

export const SecurityModeSchema = z.enum(['strict', 'standard']);
export type SecurityMode = z.infer<typeof SecurityModeSchema>;

const slug = z.string().regex(SLUG_RE, 'must be a lowercase slug (a-z, 0-9, ".", "_", "-")');

export const AccountConfigSchema = z
  .object({
    id: slug,
    name: z.string().min(1).max(120),
    provider: z.literal('claude-code').default('claude-code'),
    priority: z.number().int().min(1).max(999).default(100),
    enabled: z.boolean().default(true),
  })
  .strict();
export type AccountConfig = z.infer<typeof AccountConfigSchema>;

const ENV_NAME = /^[A-Za-z_][A-Za-z0-9_]{0,127}$/;

export const ConfigSchema = z
  .object({
    version: z.literal(1),
    accounts: z.array(AccountConfigSchema).default([]),
    preferences: z
      .object({
        default_account: slug.nullable().default(null),
        current_project: slug.nullable().default(null),
        // Account selection is always manual. These are literals on purpose:
        // configuration must not be able to enable automatic rotation.
        selection_mode: z
          .literal('manual', {
            error:
              'selection_mode must be "manual": DevHarness never selects accounts automatically',
          })
          .default('manual'),
        shared_context: z.boolean().default(true),
        preserve_sessions: z
          .literal(true, {
            error: 'preserve_sessions cannot be disabled: native sessions are never modified',
          })
          .default(true),
        auto_switch_on_usage_limit: z
          .literal(false, {
            error:
              'auto_switch_on_usage_limit must be false: DevHarness never switches accounts after a usage-limit error',
          })
          .default(false),
      })
      .strict()
      .default({
        default_account: null,
        current_project: null,
        selection_mode: 'manual',
        shared_context: true,
        preserve_sessions: true,
        auto_switch_on_usage_limit: false,
      }),
    security: z
      .object({
        mode: SecurityModeSchema.default('strict'),
        canary_detection: z.boolean().default(true),
        integrity_monitoring: z
          .literal(true, {
            error: 'integrity_monitoring cannot be disabled',
          })
          .default(true),
        audit_logging: z.literal(true, { error: 'audit_logging cannot be disabled' }).default(true),
        restricted_environment: z.boolean().default(true),
        env_passthrough: z.array(z.string().regex(ENV_NAME)).max(64).default([]),
      })
      .strict()
      .default({
        mode: 'strict',
        canary_detection: true,
        integrity_monitoring: true,
        audit_logging: true,
        restricted_environment: true,
        env_passthrough: [],
      }),
    providers: z
      .object({
        claude_code: z
          .object({
            executable: z.string().min(1).nullable().default(null),
          })
          .strict()
          .default({ executable: null }),
      })
      .strict()
      .default({ claude_code: { executable: null } }),
    // Informational only: the location is set with DEVHARNESS_HOME (default
    // ~/.devharness), and the database path is fixed. Values other than the
    // defaults are rejected so that nobody edits them expecting an effect.
    storage: z
      .object({
        directory: z.string().default('~/.devharness'),
        database: z
          .literal('data/devharness.db', {
            message:
              'storage.database is fixed (data/devharness.db); set the location with DEVHARNESS_HOME',
          })
          .default('data/devharness.db'),
      })
      .strict()
      .default({ directory: '~/.devharness', database: 'data/devharness.db' }),
  })
  .strict()
  .superRefine((cfg, ctx) => {
    const ids = new Set<string>();
    for (const a of cfg.accounts) {
      if (ids.has(a.id))
        ctx.addIssue({
          code: 'custom',
          message: `duplicate account id "${a.id}"`,
          path: ['accounts'],
        });
      ids.add(a.id);
    }
    const def = cfg.preferences.default_account;
    if (def && !ids.has(def))
      ctx.addIssue({
        code: 'custom',
        message: `default_account "${def}" is not a registered account`,
        path: ['preferences', 'default_account'],
      });
    if (cfg.security.mode === 'strict') {
      if (!cfg.security.restricted_environment)
        ctx.addIssue({
          code: 'custom',
          message: 'STRICT mode requires restricted_environment: true',
          path: ['security', 'restricted_environment'],
        });
      if (!cfg.security.canary_detection)
        ctx.addIssue({
          code: 'custom',
          message: 'STRICT mode requires canary_detection: true',
          path: ['security', 'canary_detection'],
        });
    }
  });

export type Config = z.infer<typeof ConfigSchema>;

export function defaultConfig(): Config {
  return ConfigSchema.parse({ version: 1 });
}
