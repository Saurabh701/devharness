import { existsSync } from 'node:fs';
import YAML from 'yaml';
import { ConfigSchema, defaultConfig, type Config } from './schema.js';
import { readFileNoFollow, writeFileAtomic } from '../security/fs-safe.js';
import { DevHarnessError, ExitCode } from '../util/errors.js';

const HEADER = `# DevHarness configuration (validated against a strict schema on every load).
# Security-relevant values cannot be relaxed below their safe minimum here:
# automatic account switching, disabling audit logging and disabling integrity
# monitoring are rejected. Edits made outside DevHarness are detected by
# \`devharness security verify\`.
`;

export function parseConfig(text: string, source = 'config.yaml'): Config {
  let raw: unknown;
  try {
    raw = YAML.parse(text, { maxAliasCount: 50 });
  } catch (e) {
    throw new DevHarnessError(
      `${source} is not valid YAML: ${(e as Error).message}`,
      ExitCode.USAGE,
    );
  }
  const res = ConfigSchema.safeParse(raw ?? {});
  if (!res.success) {
    const issues = res.error.issues
      .map((i) => `  - ${i.path.join('.') || '(root)'}: ${i.message}`)
      .join('\n');
    throw new DevHarnessError(`${source} failed validation:\n${issues}`, ExitCode.USAGE);
  }
  return res.data;
}

export function loadConfig(file: string): Config {
  if (!existsSync(file)) return defaultConfig();
  return parseConfig(readFileNoFollow(file, 1024 * 1024), file);
}

export function serializeConfig(cfg: Config): string {
  return HEADER + YAML.stringify(ConfigSchema.parse(cfg));
}

export function saveConfig(file: string, cfg: Config): string {
  const text = serializeConfig(cfg);
  writeFileAtomic(file, text);
  return text;
}
