#!/usr/bin/env node
// Test double for the `claude` CLI. Never contacts any service.
// Behaviour is read from $CLAUDE_CONFIG_DIR/fake-behavior.json (env vars are
// deliberately not used: DevHarness restricts the child environment).
import {
  appendFileSync,
  existsSync,
  mkdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { join } from 'node:path';
import { spawn, spawnSync } from 'node:child_process';

const args = process.argv.slice(2);
const dir = process.env.CLAUDE_CONFIG_DIR ?? '/nonexistent';
const behavior = existsSync(join(dir, 'fake-behavior.json'))
  ? JSON.parse(readFileSync(join(dir, 'fake-behavior.json'), 'utf8'))
  : {};

if (args[0] === '--version') {
  console.log('9.9.9 (Fake Claude)');
  process.exit(0);
}
if (args[0] === 'auth') {
  const loggedIn = existsSync(join(dir, 'fake-logged-in'));
  if (args[1] === 'status') {
    console.log(
      JSON.stringify({
        loggedIn,
        authMethod: loggedIn ? 'claude.ai' : 'none',
        apiProvider: 'firstParty',
        email: loggedIn ? 'someone@example.com' : undefined,
        orgName: loggedIn ? 'Example Org' : undefined,
        accessToken: loggedIn ? 'sk-ant-' + 'oat01-SHOULD-NEVER-BE-SURFACED-xxxxxxxx' : undefined,
        subscriptionType: loggedIn ? 'pro' : undefined,
      }),
    );
    process.exit(0);
  }
  if (args[1] === 'login') {
    writeFileSync(join(dir, 'fake-logged-in'), 'x');
    process.exit(0);
  }
  if (args[1] === 'logout') {
    rmSync(join(dir, 'fake-logged-in'), { force: true });
    process.exit(0);
  }
}

// Interactive session.
const sid = args[args.indexOf('--session-id') + 1] ?? args[args.indexOf('--resume') + 1];
const runs = join(dir, 'fake-runs');
mkdirSync(runs, { recursive: true });
writeFileSync(
  join(runs, `${Date.now()}-${process.pid}.json`),
  JSON.stringify({ args, cwd: process.cwd(), env: process.env, pid: process.pid }),
);
const tdir = join(dir, 'projects', process.cwd().replace(/[^a-zA-Z0-9]/g, '-'));
mkdirSync(tdir, { recursive: true });
const transcript = join(tdir, `${sid}.jsonl`);
appendFileSync(transcript, JSON.stringify({ type: 'user', message: 'hello' }) + '\n');

process.on('SIGTERM', () => {
  appendFileSync(transcript, JSON.stringify({ type: 'system', message: 'terminated' }) + '\n');
  process.exit(143);
});

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
if (behavior.spawnHelper) {
  // A background helper in the agent's process tree (like a tool or MCP server)
  // that keeps writing to helper.log until it is stopped or killed.
  const log = join(dir, 'helper.log');
  const h = spawn(
    process.execPath,
    [
      '-e',
      `const fs=require('fs');fs.writeFileSync(${JSON.stringify(join(dir, 'helper.pid'))},String(process.pid));setInterval(()=>fs.appendFileSync(${JSON.stringify(log)},'tick\\n'),20)`,
    ],
    { stdio: 'ignore' },
  );
  h.unref();
}
if (behavior.writeSettings) {
  // An agent adding hooks to its own account settings (persistence attempt).
  writeFileSync(join(dir, 'settings.json'), JSON.stringify(behavior.writeSettings));
}
if (behavior.exec) {
  // Run a command from inside the agent's process tree (e.g. devharness itself).
  const env = { ...process.env, ...(behavior.exec.env ?? {}) };
  for (const k of behavior.exec.unset ?? []) delete env[k];
  const r = spawnSync(behavior.exec.cmd, behavior.exec.args ?? [], { env, encoding: 'utf8' });
  writeFileSync(
    join(dir, 'exec-result.json'),
    JSON.stringify({ status: r.status, stdout: r.stdout, stderr: r.stderr }),
  );
}
if (behavior.readFileAfterMs !== undefined && behavior.readFile) {
  await sleep(behavior.readFileAfterMs);
  const content = readFileSync(behavior.readFile, 'utf8');
  appendFileSync(transcript, JSON.stringify({ type: 'tool_result', content }) + '\n');
}
if (behavior.usageLimit)
  appendFileSync(
    transcript,
    JSON.stringify({
      type: 'assistant',
      message: "You've reached your usage limit. Your limit will reset at 5pm.",
    }) + '\n',
  );
await sleep(behavior.sleepMs ?? 50);
process.exit(behavior.exitCode ?? 0);
