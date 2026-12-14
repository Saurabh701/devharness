import {
  chmodSync,
  copyFileSync,
  mkdirSync,
  mkdtempSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { execFileSync } from 'node:child_process';
import { App } from '../src/app.js';
import type { IO } from '../src/cli/io.js';
import { runCli } from '../src/cli/program.js';

export class TestIO implements IO {
  stdout: string[] = [];
  stderr: string[] = [];
  answers: string[] = [];
  interactive: boolean;
  readonly color = false;
  constructor(interactive = false) {
    this.interactive = interactive;
  }
  out(l = '') {
    this.stdout.push(l);
  }
  err(l = '') {
    this.stderr.push(l);
  }
  async ask(q: string) {
    this.stdout.push(q);
    const a = this.answers.shift();
    if (a === undefined) throw new Error(`unexpected prompt: ${q}`);
    return a;
  }
  get text() {
    return this.stdout.join('\n');
  }
  get errText() {
    return this.stderr.join('\n');
  }
  reset() {
    this.stdout = [];
    this.stderr = [];
  }
}

export interface Sandbox {
  root: string;
  home: string;
  bin: string;
  env: NodeJS.ProcessEnv;
  io: TestIO;
  app(): App;
  cli(...args: string[]): Promise<{ code: number; out: string; err: string }>;
  repo(name: string): string;
  cleanup(): void;
}

const FAKE = join(import.meta.dirname, 'fixtures', 'fake-claude.mjs');

/** Isolated DevHarness home + fake `claude` on PATH + scripted IO. */
export function sandbox(opts: { interactive?: boolean; withClaude?: boolean } = {}): Sandbox {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'dh-test-')));
  const home = join(root, 'home');
  const bin = join(root, 'bin');
  mkdirSync(bin, { recursive: true });
  if (opts.withClaude !== false) {
    copyFileSync(FAKE, join(bin, 'claude'));
    chmodSync(join(bin, 'claude'), 0o755);
  }
  const env: NodeJS.ProcessEnv = {
    PATH: `${bin}:${process.env.PATH}`,
    HOME: process.env.HOME,
    USER: process.env.USER,
    TMPDIR: process.env.TMPDIR,
    EDITOR: 'true',
  };
  const io = new TestIO(opts.interactive ?? false);
  const sb: Sandbox = {
    root,
    home,
    bin,
    env,
    io,
    app: () => new App({ io, home, env }),
    async cli(...args: string[]) {
      io.reset();
      process.exitCode = 0;
      await runCli(args, { io, home, env });
      const code = Number(process.exitCode ?? 0);
      process.exitCode = 0;
      return { code, out: io.text, err: io.errText };
    },
    repo(name: string) {
      const dir = join(root, 'repos', name);
      mkdirSync(dir, { recursive: true });
      const git = (...a: string[]) =>
        execFileSync('git', a, {
          cwd: dir,
          stdio: 'ignore',
          env: {
            ...process.env,
            GIT_AUTHOR_NAME: 't',
            GIT_AUTHOR_EMAIL: 't@example.com',
            GIT_COMMITTER_NAME: 't',
            GIT_COMMITTER_EMAIL: 't@example.com',
          },
        });
      git('init', '-q', '-b', 'main');
      writeFileSync(join(dir, 'README.md'), `# ${name}\n`);
      git('add', '.');
      git('commit', '-qm', 'initial commit');
      return dir;
    },
    cleanup() {
      rmSync(root, { recursive: true, force: true });
    },
  };
  return sb;
}

export function setBehavior(home: string, account: string, behavior: Record<string, unknown>) {
  writeFileSync(join(home, 'accounts', account, 'fake-behavior.json'), JSON.stringify(behavior));
}
