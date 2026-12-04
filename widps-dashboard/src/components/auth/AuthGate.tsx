import { useEffect, useState, type FormEvent, type ReactNode } from 'react';
import { AnimatePresence, motion } from 'framer-motion';
import { ShieldCheck, LogIn, X, Lock } from 'lucide-react';
import { fetchSession, login, trackActivity, type SessionInfo, type UnauthorizedReason } from '../../lib/session';
import { SessionContext } from './SessionContext';
import { useHashRoute, getRouteFromUrl, type RouteKey } from '../../hooks/useHashRoute';
import { useTheme } from '../../hooks/useTheme';
import type { PageKey } from '../../config/navigation';
import LandingExperience from '../../pages/LandingExperience';

const REASON_TEXT: Record<string, string> = {
  expired: 'Your session expired. Sign in again.',
  anomaly: 'Your session was used from a different browser or network and was ended. Sign in again.',
  invalid: 'Your session is no longer valid. Sign in again.',
};

/**
 * Combines the public 3D Landing Experience with the authenticated WIDPS Operations Console.
 * Live console routes remain strictly protected by valid backend session authentication.
 */
export default function AuthGate({ children }: { children: ReactNode }) {
  const [route, navigate] = useHashRoute();
  const [theme, toggleTheme] = useTheme();
  const [session, setSession] = useState<SessionInfo | null>(null);
  const [checking, setChecking] = useState(true);
  const [notice, setNotice] = useState('');
  const [authModalOpen, setAuthModalOpen] = useState(false);
  const [pendingTarget, setPendingTarget] = useState<PageKey>('overview');

  useEffect(() => {
    const initialRoute = getRouteFromUrl();
    fetchSession()
      .then((s) => {
        setSession(s);
        if (!s && initialRoute !== 'landing') {
          setPendingTarget(initialRoute);
          setAuthModalOpen(true);
        }
      })
      .catch(() => {
        setSession(null);
        if (initialRoute !== 'landing') {
          setPendingTarget(initialRoute);
          setAuthModalOpen(true);
        }
      })
      .finally(() => setChecking(false));

    const onUnauthorized = (e: Event) => {
      const reason = (e as CustomEvent<UnauthorizedReason>).detail;
      setSession(null);
      setNotice(REASON_TEXT[reason] ?? '');
      setAuthModalOpen(true);
    };
    window.addEventListener('widps:unauthorized', onUnauthorized);
    return () => window.removeEventListener('widps:unauthorized', onUnauthorized);
  }, []);

  useEffect(() => {
    if (!checking && !session && route !== 'landing') {
      setPendingTarget(route);
      setAuthModalOpen(true);
    }
  }, [checking, session, route]);

  useEffect(() => (session ? trackActivity() : undefined), [session]);

  const handleEnterConsole = (target: PageKey = 'overview') => {
    if (session) {
      navigate(target);
      window.scrollTo({ top: 0, behavior: 'auto' });
      return;
    }
    setPendingTarget(target);
    setAuthModalOpen(true);
  };

  if (checking) {
    return <div className="min-h-screen w-full bg-[var(--color-bg)] ops-grid-bg" aria-busy="true" />;
  }

  const showLanding = !session || route === 'landing';

  return (
    <SessionContext.Provider
      value={
        session
          ? {
              session,
              onSignedOut: () => {
                setSession(null);
                navigate('landing');
              },
            }
          : null
      }
    >
      <AnimatePresence mode="wait">
        {showLanding ? (
          <motion.div
            key="landing-view"
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={{ opacity: 0 }}
            transition={{ duration: 0.25 }}
          >
            <LandingExperience
              isAuthenticated={Boolean(session)}
              theme={theme}
              onToggleTheme={toggleTheme}
              onEnterConsole={handleEnterConsole}
            />
          </motion.div>
        ) : (
          <motion.div
            key="console-view"
            initial={{ opacity: 0, y: 8 }}
            animate={{ opacity: 1, y: 0 }}
            exit={{ opacity: 0 }}
            transition={{ duration: 0.22 }}
          >
            {children}
          </motion.div>
        )}
      </AnimatePresence>

      <AuthModal
        open={authModalOpen && !session}
        notice={notice}
        targetRoute={pendingTarget}
        onClose={() => {
          setAuthModalOpen(false);
          if (route !== 'landing') {
            navigate('landing' as RouteKey);
          }
        }}
        onSignedIn={(s) => {
          setNotice('');
          setSession(s);
          setAuthModalOpen(false);
          navigate(pendingTarget);
          window.scrollTo({ top: 0, behavior: 'auto' });
        }}
      />
    </SessionContext.Provider>
  );
}

function AuthModal({
  open,
  notice,
  targetRoute,
  onClose,
  onSignedIn,
}: {
  open: boolean;
  notice: string;
  targetRoute: PageKey;
  onClose: () => void;
  onSignedIn: (s: SessionInfo) => void;
}) {
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (busy) return;
    setBusy(true);
    setError('');
    const res = await login(username.trim(), password).catch(() => ({
      ok: false as const,
      error: 'Sensor unreachable.',
    }));
    setBusy(false);
    setPassword('');
    if (res.ok) onSignedIn(res.session);
    else setError(res.error);
  };

  return (
    <AnimatePresence>
      {open && (
        <motion.div
          initial={{ opacity: 0 }}
          animate={{ opacity: 1 }}
          exit={{ opacity: 0 }}
          className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/70 backdrop-blur-md"
        >
          <motion.form
            onSubmit={submit}
            role="dialog"
            aria-modal="true"
            initial={{ opacity: 0, scale: 0.96, y: 12 }}
            animate={{ opacity: 1, scale: 1, y: 0 }}
            exit={{ opacity: 0, scale: 0.96, y: 12 }}
            transition={{ duration: 0.2 }}
            aria-labelledby="login-title"
            className="w-full max-w-sm rounded-2xl cyber-glass p-6 space-y-4 relative"
          >
            <button
              type="button"
              onClick={onClose}
              aria-label="Close sign in dialog"
              className="absolute top-4 right-4 w-8 h-8 rounded-lg flex items-center justify-center text-[var(--color-text-muted)] hover:text-[var(--color-text)] hover:bg-white/5 transition-colors cursor-pointer"
            >
              <X size={16} />
            </button>

            <div className="flex items-center gap-3 pr-8">
              <div className="w-10 h-10 rounded-xl bg-sky-500/12 border border-sky-400/30 flex items-center justify-center shrink-0">
                <ShieldCheck size={20} className="text-sky-400" />
              </div>
              <div>
                <h2 id="login-title" className="text-base font-semibold">
                  WIDPS Sensor Auth
                </h2>
                <p className="text-xs text-[var(--color-text-muted)]">
                  Target module: <span className="data-mono text-sky-400">/{targetRoute}</span>
                </p>
              </div>
            </div>

            {notice && (
              <p
                role="status"
                className="text-xs rounded-lg border border-yellow-500/30 bg-yellow-500/10 text-yellow-300 px-3 py-2"
              >
                {notice}
              </p>
            )}

            <label className="block text-xs space-y-1.5">
              <span className="text-[var(--color-text-secondary)]">Username</span>
              <input
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                autoComplete="username"
                autoFocus
                required
                maxLength={32}
                className="w-full h-10 px-3 rounded-xl bg-[var(--color-bg)] border border-[var(--color-border)] text-sm outline-none focus:border-sky-400 transition-colors"
              />
            </label>

            <label className="block text-xs space-y-1.5">
              <span className="text-[var(--color-text-secondary)]">Password</span>
              <input
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                autoComplete="current-password"
                required
                className="w-full h-10 px-3 rounded-xl bg-[var(--color-bg)] border border-[var(--color-border)] text-sm outline-none focus:border-sky-400 transition-colors"
              />
            </label>

            {error && (
              <p role="alert" className="text-xs text-[var(--color-accent-danger)]">
                {error}
              </p>
            )}

            <button
              type="submit"
              disabled={busy}
              className="w-full h-10 rounded-xl bg-sky-500 hover:bg-sky-400 text-slate-950 text-sm font-semibold flex items-center justify-center gap-2 disabled:opacity-60 transition-colors cursor-pointer"
            >
              <LogIn size={15} /> {busy ? 'Authenticating…' : 'Sign In to Console'}
            </button>

            <div className="flex items-center gap-1.5 text-[10px] text-[var(--color-text-muted)] pt-1">
              <Lock size={11} className="shrink-0" />
              <span>Sessions expire after 15 minutes of inactivity or 8 hours total.</span>
            </div>
          </motion.form>
        </motion.div>
      )}
    </AnimatePresence>
  );
}
