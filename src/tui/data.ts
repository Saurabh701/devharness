/**
 * Read-only snapshot for the dashboard. The TUI renders this and returns the
 * user's chosen action; all work is done by the regular CLI commands.
 */
import type { App } from '../app.js';
import { AccountService } from '../accounts/service.js';
import { ProjectService } from '../projects/service.js';
import { SessionService } from '../sessions/service.js';

export interface DashboardData {
  home: string;
  mode: string;
  integrityOk: boolean;
  openEvents: number;
  canaries: number;
  accounts: { id: string; name: string; priority: number; enabled: boolean; isDefault: boolean }[];
  projects: { id: string; path: string; preferredAccount: string | null; current: boolean }[];
  sessions: {
    id: string;
    projectId: string;
    accountId: string;
    status: string;
    branch: string | null;
    startedAt: string;
  }[];
  recent: { id: string; projectId: string; accountId: string; status: string }[];
  error?: string;
}

export function loadDashboard(app: App): DashboardData {
  const sessions = new SessionService(app);
  const active = sessions.list({});
  const recent = sessions
    .list({ all: true, limit: 10 })
    .filter((s) => !['starting', 'running', 'paused'].includes(s.status));
  return {
    home: app.paths.home,
    mode: app.config.security.mode,
    integrityOk: app.verifyIntegrity().ok,
    openEvents: app.events.list({ openOnly: true }).length,
    canaries: app.canaries.list().length,
    accounts: new AccountService(app).list().map((a) => ({
      id: a.id,
      name: a.name,
      priority: a.priority,
      enabled: a.enabled,
      isDefault: a.isDefault,
    })),
    projects: new ProjectService(app).list().map((p) => ({
      id: p.id,
      path: p.path,
      preferredAccount: p.preferredAccount,
      current: app.config.preferences.current_project === p.id,
    })),
    sessions: active.map((s) => ({
      id: s.id,
      projectId: s.projectId,
      accountId: s.accountId,
      status: s.status,
      branch: s.branch,
      startedAt: s.startedAt,
    })),
    recent: recent.map((s) => ({
      id: s.id,
      projectId: s.projectId,
      accountId: s.accountId,
      status: s.status,
    })),
  };
}

export type DashboardAction =
  { type: 'quit' } | { type: 'refresh' } | { type: 'cli'; args: string[]; pause: boolean };
