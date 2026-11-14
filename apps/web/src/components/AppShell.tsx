import type { ReactNode } from 'react';
import { NavLink } from 'react-router-dom';
import { useAuth } from '../auth/AuthContext.js';
import { RoleBadge } from './StatusBadges.js';

export interface AppShellProps {
  readonly children: ReactNode;
}

export function AppShell({ children }: AppShellProps) {
  const { user, authNotice, isLoggingOut, logout, clearAuthNotice } = useAuth();

  if (!user) {
    return null;
  }

  return (
    <div className="sf-app">
      <header className="sf-navbar">
        <div className="sf-navbar-inner">
          <div className="sf-brand">
            <span className="sf-brand-mark">SecureFlow</span>
            <span className="sf-brand-sub">AppSec Workbench</span>
          </div>

          <nav className="sf-nav-links" aria-label="Primary navigation">
            <NavLink
              to="/workspace"
              className={({ isActive }) =>
                isActive ? 'sf-nav-link sf-nav-link-active' : 'sf-nav-link'
              }
            >
              Workspace
            </NavLink>
            <NavLink
              to="/projects"
              className={({ isActive }) =>
                isActive ? 'sf-nav-link sf-nav-link-active' : 'sf-nav-link'
              }
            >
              Projects
            </NavLink>
            <NavLink
              to="/findings"
              className={({ isActive }) =>
                isActive ? 'sf-nav-link sf-nav-link-active' : 'sf-nav-link'
              }
            >
              Findings
            </NavLink>
            <NavLink
              to="/tasks"
              className={({ isActive }) =>
                isActive ? 'sf-nav-link sf-nav-link-active' : 'sf-nav-link'
              }
            >
              Tasks
            </NavLink>
            {user.globalRole === 'ADMIN' ? (
              <NavLink
                to="/audit-events"
                className={({ isActive }) =>
                  isActive ? 'sf-nav-link sf-nav-link-active' : 'sf-nav-link'
                }
              >
                Audit Events
              </NavLink>
            ) : null}
          </nav>

          <div className="sf-navbar-account">
            <RoleBadge role={user.globalRole} />
            <button
              type="button"
              className="sf-button sf-button-danger sf-button-sm"
              onClick={() => void logout()}
              disabled={isLoggingOut}
            >
              {isLoggingOut ? 'Signing out...' : 'Sign out'}
            </button>
          </div>
        </div>
      </header>

      <main className="sf-main">
        {authNotice ? (
          <div className="sf-alert sf-alert-warning sf-alert-row" role="status">
            <span>{authNotice.message}</span>
            <button
              type="button"
              className="sf-button sf-button-secondary sf-button-sm"
              onClick={clearAuthNotice}
            >
              Dismiss
            </button>
          </div>
        ) : null}
        {children}
      </main>
    </div>
  );
}
