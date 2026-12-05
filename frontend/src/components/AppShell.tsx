import { NavLink, Outlet, useNavigate } from 'react-router-dom';
import { History, LayoutDashboard, LogOut, ShieldCheck, ShieldHalf, Upload } from 'lucide-react';
import { useAuth } from '../hooks/authContext';

export function AppShell() {
  const { user, logout } = useAuth();
  const navigate = useNavigate();

  const handleLogout = async () => {
    await logout();
    navigate('/login');
  };

  const navClass = ({ isActive }: { isActive: boolean }) =>
    `inline-flex items-center gap-2 rounded-lg px-3 py-2 text-sm font-medium transition ${
      isActive
        ? 'bg-sky-500/15 text-sky-300 ring-1 ring-sky-500/30'
        : 'text-slate-300 hover:bg-slate-800/80 hover:text-white'
    }`;

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100">
      <header className="sticky top-0 z-20 border-b border-slate-800/90 bg-slate-950/90 backdrop-blur">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-4 px-4 py-3 sm:px-6">
          <div className="flex items-center gap-6">
            <NavLink to="/" className="flex items-center gap-2.5 text-lg font-bold tracking-tight text-white">
              <span className="flex h-8 w-8 items-center justify-center rounded-lg bg-sky-500/15 text-sky-400 ring-1 ring-sky-500/40">
                <ShieldCheck className="h-5 w-5" aria-hidden="true" />
              </span>
              SecureScan
            </NavLink>
            <nav className="flex flex-wrap items-center gap-1.5" aria-label="Main navigation">
              <NavLink to="/" end className={navClass}>
                <LayoutDashboard className="h-4 w-4" aria-hidden="true" />
                Dashboard
              </NavLink>
              <NavLink to="/upload" className={navClass}>
                <Upload className="h-4 w-4" aria-hidden="true" />
                Upload File
              </NavLink>
              <NavLink to="/scans" className={navClass}>
                <History className="h-4 w-4" aria-hidden="true" />
                Scan History
              </NavLink>
              {user?.role === 'ADMIN' && (
                <NavLink to="/admin" className={navClass}>
                  <ShieldHalf className="h-4 w-4" aria-hidden="true" />
                  Admin Health
                </NavLink>
              )}
            </nav>
          </div>

          <div className="flex items-center gap-3">
            {user && (
              <div className="hidden text-right sm:block">
                <p className="text-xs font-medium text-slate-200">{user.email}</p>
                <p className="font-mono text-[10px] uppercase tracking-wider text-sky-400">{user.role}</p>
              </div>
            )}
            <button
              type="button"
              onClick={handleLogout}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-800 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-300 transition hover:bg-slate-800 hover:text-white"
            >
              <LogOut className="h-3.5 w-3.5" aria-hidden="true" />
              Sign out
            </button>
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-7xl px-4 py-8 sm:px-6">
        <Outlet />
      </main>
    </div>
  );
}
