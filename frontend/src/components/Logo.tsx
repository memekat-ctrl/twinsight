import koiSymbol from "../assets/twinsight-koi.png";

/** Shared koi symbol for the sidebar, login and network illustration. */
export function TwinMark(_props: { prefix: string }) {
  return <image href={koiSymbol} x="0" y="0" width="64" height="64" preserveAspectRatio="xMidYMid meet" />;
}

export function Logo({ size = 32, withName = true }: { size?: number; withName?: boolean }) {

  return <span className="brand-logo">
    <svg width={size} height={size} viewBox="0 0 64 64" aria-hidden="true"><TwinMark prefix="brand" /></svg>
    {withName && <span style={{ fontWeight: 600, fontSize: size * 0.62, letterSpacing: "-0.025em" }}>TwinSight</span>}
  </span>;
}
