import { useEffect, useState, type FormEvent } from "react";
import { Navigate, useLocation, useSearchParams } from "react-router-dom";
import { ApiError } from "../api/client";
import { useAuth } from "../auth/AuthContext";
import { fetchGoogleConfig, googleMessage, googleStartUrl } from "../auth/google";
import { AlertIcon, FileIcon, FlaskIcon, LockIcon, MailIcon, SearchIcon } from "../components/Icons";
import { Logo } from "../components/Logo";
import { NetworkIllustration } from "../components/NetworkIllustration";

/** Connection and server problems never get password or lockout advice. A refused sign-in keeps the
 * backend's single message, which deliberately does not reveal whether an account exists or is locked. */
export function signInError(err: unknown): { text: string; rejected: boolean } {
  if (err instanceof ApiError && err.status === 401) {
    return { text: `${err.message} After 5 failed attempts, sign-in is paused for 15 minutes.`, rejected: true };
  }
  if (err instanceof ApiError && err.status === 0) {
    return { text: "Cannot reach TwinSight. Check that the backend is running, then try again.", rejected: false };
  }
  if (err instanceof ApiError && err.status === 422) {
    return { text: "Enter your email address and password.", rejected: false };
  }
  const code = err instanceof ApiError ? ` (error ${err.status})` : "";
  return { text: `TwinSight could not complete sign-in because of a server problem${code}. Try again in a moment.`, rejected: false };
}

export function LoginPage() {
  const { user, signIn } = useAuth();
  const location = useLocation();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [searchParams] = useSearchParams();
  // Two separate slots so the message sits next to the option it belongs to: password problems by the password form,
  // Google callback results directly under the Google button. Neither pushes the other option out of view.
  const [error, setError] = useState<string | null>(null);
  const [googleError, setGoogleError] = useState<string | null>(() => googleMessage(searchParams.get("error")));
  const [busy, setBusy] = useState(false);
  const [googleEnabled, setGoogleEnabled] = useState<boolean | null>(null);   // null: not known yet
  const [autoCreate, setAutoCreate] = useState(false);
  useEffect(() => {
    let live = true;
    fetchGoogleConfig().then((c) => { if (live) { setGoogleEnabled(c.enabled); setAutoCreate(c.auto_create === true); } })
      .catch(() => { if (live) setGoogleEnabled(false); });
    return () => { live = false; };
  }, []);

  if (user) {
    const from = (location.state as { from?: string } | null)?.from ?? "/";
    return <Navigate to={from} replace />;
  }

  async function submit(event: FormEvent) {
    event.preventDefault();
    setError(null);
    setGoogleError(null);
    setBusy(true);
    try {
      await signIn(email.trim(), password);
    } catch (err) {
      const { text, rejected } = signInError(err);
      setError(text);
      if (rejected) setPassword(""); // only when the credentials were actually refused
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="login">
      <form className="login-form" onSubmit={submit} noValidate>
        <div className="login-brand"><Logo size={64} /></div>
        <div>
          <h1>Sign in to TwinSight</h1>
        </div>
        <div className="field">
          <label htmlFor="email">Email</label>
          <div className="input-wrap">
            <MailIcon />
            <input id="email" className="input" type="email" autoComplete="username" required
              placeholder="you@company.com" value={email} onChange={(e) => setEmail(e.target.value)} />
          </div>
        </div>
        <div className="field">
          <label htmlFor="password">Password</label>
          <div className="input-wrap">
            <LockIcon />
            <input id="password" className="input" type="password" autoComplete="current-password" required
              value={password} onChange={(e) => setPassword(e.target.value)} />
          </div>
        </div>
        {error && <Notice text={error} />}
        <button className="btn btn-primary" type="submit" disabled={busy || !email || !password}>
          {busy ? "Signing in…" : "Sign in"}
        </button>
        {/* a Google result with the button hidden (server not configured) still has to be readable somewhere */}
        {googleError && googleEnabled === false && <Notice text={googleError} />}
        {googleEnabled && (
          <div className="login-alt">
            <span className="login-or">or</span>
            {/* a plain link: the backend redirects to Google and back; no token ever passes through this page */}
            <a className="btn btn-google" href={googleStartUrl("login")}>
              <GoogleMark /> Sign in with Google
            </a>
            {googleError && <Notice text={googleError} />}
            {autoCreate && <small className="muted">New to TwinSight? Sign in with Google to create an account.</small>}
          </div>
        )}
      </form>

      <div className="login-art">
        <NetworkIllustration />
        <div className="login-points">
          <h2>Understand your network<br />with confidence.</h2>
          <ul>
            <li><FileIcon /> Upload a configuration snapshot</li>
            <li><SearchIcon /> See which requirements pass or fail, and why</li>
            <li><FlaskIcon /> Test a fix on a copy before anyone changes a device</li>
          </ul>
        </div>
      </div>
    </div>
  );
}

function Notice({ text }: { text: string }) {
  return (
    <div className="notice login-notice" role="alert">
      <AlertIcon />
      <span>{text}</span>
    </div>
  );
}

function GoogleMark() {
  return (
    <svg aria-hidden="true" width="18" height="18" viewBox="0 0 48 48">
      <path fill="#EA4335" d="M24 9.5c3.5 0 6.6 1.2 9 3.5l6.7-6.7C35.6 2.6 30.2 0 24 0 14.6 0 6.5 5.4 2.6 13.3l7.8 6.1C12.3 13.6 17.7 9.5 24 9.5z" />
      <path fill="#4285F4" d="M46.5 24.5c0-1.6-.1-3.1-.4-4.5H24v9h12.7c-.6 3-2.3 5.5-4.8 7.2l7.5 5.8c4.4-4.1 7.1-10.1 7.1-17.5z" />
      <path fill="#FBBC05" d="M10.4 28.6A14.5 14.5 0 0 1 9.5 24c0-1.6.3-3.1.8-4.6l-7.8-6.1A24 24 0 0 0 0 24c0 3.9.9 7.5 2.6 10.7l7.8-6.1z" />
      <path fill="#34A853" d="M24 48c6.5 0 11.9-2.1 15.9-5.8l-7.5-5.8c-2.1 1.4-4.9 2.3-8.4 2.3-6.3 0-11.7-4.1-13.6-9.9l-7.8 6.1C6.5 42.6 14.6 48 24 48z" />
    </svg>
  );
}
