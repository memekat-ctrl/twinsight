import type { ReactNode } from "react";
import { Link } from "react-router-dom";
import { Logo } from "../../components/Logo";

/** Signed out: the guide on the login page's background, with the logo and a way back to sign in. */
export function PublicGuideShell({ children }: { children: ReactNode }) {
  return (
    <div className="guide-public">
      <header className="guide-public-head">
        <Logo size={40} />
        <Link to="/login" className="guide-back">Back to sign in</Link>
      </header>
      <main>{children}</main>
    </div>
  );
}
