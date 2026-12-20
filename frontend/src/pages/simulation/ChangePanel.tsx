import { useEffect, useRef, useState, type FormEvent } from "react";
import { api, ApiError } from "../../api/client";
import type { Candidate, DeviceAcls, Topology } from "../../api/types";
import { roleText } from "../network/graph";

type Kind = "firewall_policy" | "ios_acl" | "static_route" | "trunk_vlan" | "no_shutdown" | "assume_service" | "assume_interface";
/** `types`: the backend change types a form kind covers. The firewall kind covers FortiOS policies and ASA access-lists;
 *  which controls appear depends on the device chosen (the backend says what platform its configuration is). */
const KINDS: { kind: Kind; label: string; roles: string[]; types?: string[] }[] = [
  { kind: "firewall_policy", label: "Firewall policy / access-list", roles: ["firewall"], types: ["firewall_policy", "asa_acl"] },
  { kind: "ios_acl", label: "Router access-list (IOS)", roles: ["router"], types: ["ios_acl"] },
  { kind: "static_route", label: "Static route", roles: ["firewall", "router"] },
  { kind: "trunk_vlan", label: "Add VLAN to a trunk", roles: ["switch"] },
  { kind: "no_shutdown", label: "Re-enable an interface (no shutdown)", roles: ["switch", "router"] },
  { kind: "assume_service", label: "Assume a service is restarted (projected)", roles: [] },
  { kind: "assume_interface", label: "Assume interface restored (projected)", roles: [] },
];

/** Writes one structured change by hand. The backend validates it against the REAL configuration. */
export function ChangeForm({ topology, findingId, onCreated, supported = null }: {
  topology: Topology; findingId: number; onCreated: (c: Candidate) => void;
  /** Change types this finding supports (from the backend); null = not known yet, offer all. */
  supported?: string[] | null;
}) {
  const kinds = supported ? KINDS.filter((k) => (k.types ?? [k.kind]).some((t) => supported.includes(t))) : KINDS;
  const [kind, setKind] = useState<Kind>(kinds[0]?.kind ?? "firewall_policy");
  const [f, setF] = useState<Record<string, string>>({ operation: "set_action", action: "accept" });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  // The chosen firewall's access-lists (ASA) or just its platform (anything else), read from the configuration the
  // candidate would edit. null = not loaded yet; the FortiOS controls stay until the backend says "asa".
  const [acls, setAcls] = useState<DeviceAcls | null>(null);
  const [aclError, setAclError] = useState<string | null>(null);
  useEffect(() => {
    setAcls(null); setAclError(null);
    if ((kind !== "firewall_policy" && kind !== "ios_acl") || !f.device) return;
    let live = true;
    api<DeviceAcls>(`/findings/${findingId}/devices/${encodeURIComponent(f.device)}/acls`)
      .then((view) => { if (live) setAcls(view); })
      .catch((err) => { if (live) setAclError(err instanceof ApiError ? err.message : "The device's access-lists could not be read."); });
    return () => { live = false; };
  }, [kind, f.device, findingId]);
  const asa = kind === "firewall_policy" && acls?.platform === "asa" ? acls : null;
  const ios = kind === "ios_acl" && acls?.platform === "ios" ? acls : null;
  const roles = KINDS.find((k) => k.kind === kind)!.roles;
  const devices = kind === "assume_service" ? topology.devices.filter((d) => d.ip)
    : kind === "assume_interface" ? topology.devices.filter((d) => (d.interfaces ?? []).length > 0)
    : topology.devices.filter((d) => roles.includes(d.role ?? ""));
  const device = topology.devices.find((d) => d.id === f.device);
  const set = (patch: Record<string, string>) => setF((prev) => ({ ...prev, ...patch }));

  function change(): Record<string, unknown> {
    const list = asa ?? ios;
    if (list) {
      const op = f.asa_operation ?? "delete_entry";
      const entriesOf = list.acls.find((a) => a.name === f.acl)?.entries ?? [];
      const at = (index: string | undefined) => entriesOf.find((e) => String(e.index) === index);
      const anchor = at(op === "insert_entry" ? f.anchor_index : f.entry_index);
      const target = op === "move_entry" ? at(f.target_index) : undefined;
      return { type: asa ? "asa_acl" : "ios_acl", device: f.device, acl: f.acl, operation: op,
        ...(anchor ? { entry_index: anchor.index, entry_text: anchor.body } : {}),
        ...(op === "move_entry" && target ? { target_index: target.index, target_text: target.body } : {}),
        ...(op === "set_action" ? { action: oppositeAclAction(anchor?.action) } : {}),
        ...(op === "insert_entry" ? { position: f.position ?? "before",
          entry: { action: f.new_action ?? "permit", protocol: f.new_protocol ?? "tcp", source: f.new_source ?? "", destination: f.new_destination ?? "",
                   ...(f.new_port ? { port: f.new_port } : {}) } } : {}) };
    }
    switch (kind) {
      case "firewall_policy": return { type: kind, device: f.device, operation: f.operation, policy_id: f.policy_id,
        ...(f.operation === "set_action" ? { action: f.action } : {}),
        ...(f.operation === "set_source" ? { srcaddr: (f.srcaddr ?? "").split(",").map((x) => x.trim()).filter(Boolean) } : {}),
        ...(f.operation === "move_policy" ? { [(f.position ?? "before") === "after" ? "after" : "before"]: f.target_id } : {}) };
      case "static_route": return { type: kind, device: f.device, network: f.network, gateway: f.gateway, ...(f.interface ? { interface: f.interface } : {}) };
      case "trunk_vlan": return { type: kind, device: f.device, interface: f.interface, vlan: Number(f.vlan) };
      case "no_shutdown": return { type: kind, device: f.device, interface: f.interface };
      case "assume_service": return { type: kind, asset_id: f.device, service: f.service };
      case "assume_interface": return { type: kind, asset_id: f.device, interface: f.interface };
      case "ios_acl": return { type: kind, device: f.device, acl: f.acl, operation: "delete_entry" };   // only reached before the access-lists load
    }
  }

  async function submit(event: FormEvent) {
    event.preventDefault();
    setBusy(true); setError(null);
    try {
      onCreated(await api<Candidate>(`/findings/${findingId}/candidates`, { method: "POST", json: { change: change() } }));
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "The change could not be created.");
    } finally { setBusy(false); }
  }

  const field = (name: string, label: string, placeholder = "") => (
    <div className="field"><label htmlFor={`chg-${name}`}>{label}</label>
      <input id={`chg-${name}`} className="select" value={f[name] ?? ""} placeholder={placeholder} onChange={(e) => set({ [name]: e.target.value })} /></div>
  );
  return (
    <form className="change-form" onSubmit={submit} aria-label="Write a change by hand">
      <div className="field"><label htmlFor="chg-kind">Change</label>
        <select id="chg-kind" className="select" value={kind} onChange={(e) => { setKind(e.target.value as Kind); setF({ operation: "set_action", action: "accept" }); }}>
          {kinds.map((k) => <option key={k.kind} value={k.kind}>{k.label}</option>)}</select></div>
      <div className="field"><label htmlFor="chg-device">{kind === "assume_service" ? "Server" : "Device"}</label>
        <select id="chg-device" className="select" value={f.device ?? ""} onChange={(e) => set({ device: e.target.value, interface: "" })}>
          <option value="">Choose…</option>{devices.map((d) => <option key={d.id} value={d.id}>{d.name} ({roleText(d.role)})</option>)}</select></div>
      {(kind === "firewall_policy" || kind === "ios_acl") && aclError && <p className="form-error" role="alert">{aclError}</p>}
      {asa && <AsaControls acls={asa} f={f} set={set} />}
      {ios && <AsaControls acls={ios} f={f} set={set} />}
      {kind === "ios_acl" && f.device && acls && acls.platform !== "ios" && <p className="form-error" role="alert">{f.device} is not a Cisco IOS router.</p>}
      {kind === "firewall_policy" && !asa && <>
        {acls?.platform === "fortigate" && <p className="muted small">FortiGate: policies by ID.</p>}
        <div className="field"><label htmlFor="chg-operation">Operation</label>
          <select id="chg-operation" className="select" value={f.operation} onChange={(e) => set({ operation: e.target.value })}>
            <option value="set_action">Set the action</option><option value="set_source">Narrow the source</option><option value="delete_policy">Delete the policy</option>
            <option value="move_policy">Move the policy (change its order)</option></select></div>
        {field("policy_id", "Policy ID", "e.g. 40")}
        {f.operation === "set_action" && <div className="field"><label htmlFor="chg-action">Action</label>
          <select id="chg-action" className="select" value={f.action} onChange={(e) => set({ action: e.target.value })}>
            <option value="accept">accept</option><option value="deny">deny</option></select>
          <small className="muted">A policy with no action line is deny by default; setting accept inserts the explicit line.</small></div>}
        {f.operation === "set_source" && field("srcaddr", "Address objects (comma-separated)", "e.g. IT-PC")}
        {f.operation === "move_policy" && <>
          <div className="field"><label htmlFor="chg-position">Position</label>
            <select id="chg-position" className="select" value={f.position ?? "before"} onChange={(e) => set({ position: e.target.value })}>
              <option value="before">directly above</option><option value="after">directly below</option></select></div>
          {field("target_id", "Other policy ID", "e.g. 1")}
          <small className="muted">The whole policy block moves; its ID and settings stay as they are. The order decides which policy a flow matches first.</small>
        </>}
      </>}
      {kind === "static_route" && <>{field("network", "Network", "e.g. 10.10.30.0/24")}{field("gateway", "Next hop", "e.g. 10.0.0.6")}</>}
      {["static_route", "trunk_vlan", "no_shutdown", "assume_interface"].includes(kind) && (
        <div className="field"><label htmlFor="chg-interface">Interface{kind === "static_route" ? " (FortiGate only)" : ""}</label>
          <select id="chg-interface" className="select" value={f.interface ?? ""} onChange={(e) => set({ interface: e.target.value })}>
            <option value="">Choose…</option>{(device?.interfaces ?? []).map((i) => <option key={i}>{i}</option>)}</select></div>)}
      {kind === "trunk_vlan" && field("vlan", "VLAN", "e.g. 40")}
      {kind === "assume_service" && field("service", "Service name", "e.g. web")}
      {kind === "assume_interface" && <p className="muted small">Assumes the recorded interface is admin up and oper up. The dated observation is kept
        unchanged; the configuration is not changed, so this enables no traffic path and fixes no configuration fault.</p>}
      {error && <p className="form-error" role="alert">{error}</p>}
      <button className="btn" type="submit" disabled={busy || !f.device || (kind === "firewall_policy" && !asa && f.operation === "move_policy" && !f.target_id)
        || (!!(asa ?? ios) && asaIncomplete(f)) || (kind === "ios_acl" && !ios)}>{busy ? "Checking…" : "Create candidate"}</button>
      {!(asa || ios) && <p className="muted small">The change is checked against the uploaded configuration. Nothing is applied to any device.</p>}
    </form>
  );
}

function oppositeAclAction(action: string | null | undefined): "permit" | "deny" {
  return action === "permit" ? "deny" : "permit";
}

function asaIncomplete(f: Record<string, string>): boolean {
  const op = f.asa_operation ?? "delete_entry";
  if (!f.acl) return true;
  if (op === "delete_entry") return !f.entry_index;
  if (op === "move_entry") return !f.entry_index || !f.target_index || f.entry_index === f.target_index;
  if (op === "set_action") return !f.entry_index;
  if ((f.position ?? "before") !== "end" && !f.anchor_index) return true;
  return !f.new_source || !f.new_destination;
}

/** Cisco ASA: named, ordered access-lists read from the uploaded configuration. Two operations in this release:
 *  remove an exact entry, or insert a narrow entry before/after a chosen entry (or at the end). */
function AsaControls({ acls, f, set }: { acls: DeviceAcls; f: Record<string, string>; set: (patch: Record<string, string>) => void }) {
  const deciding = acls.deciding;
  const order = acls.order;
  const isIos = acls.platform === "ios";
  const op = f.asa_operation ?? "delete_entry";
  const listWord = isIos ? "Router access-list" : "Access-list";
  const aclName = f.acl ?? "";
  const initialised = useRef<DeviceAcls | null>(null);
  useEffect(() => {
    // first render for this device's access-lists: preselect the verified deciding entry, else the first applied access-list
    if (initialised.current === acls) return;
    initialised.current = acls;
    const first = acls.acls.find((a) => a.bindings.length > 0) ?? acls.acls[0];
    const name = deciding?.verified && deciding.acl ? deciding.acl : first?.name ?? "";
    const index = deciding?.verified && deciding.index ? String(deciding.index) : "";
    set({ acl: name, entry_index: index, anchor_index: index, position: "before", asa_operation: "delete_entry",
          target_index: index, move_index: order?.verified && order.later_permit ? String(order.later_permit.index) : "",
          new_action: "permit", new_protocol: "tcp" });
  }, [acls, deciding, set]);
  const acl = acls.acls.find((a) => a.name === aclName);
  const applied = (a: DeviceAcls["acls"][number]) => a.bindings.length
    ? a.bindings.map((b) => `applied ${b.direction} on ${b.nameif}${b.interface ? ` (${b.interface})` : ""}`).join(", ") : "not applied";
  const entryLabel = (e: DeviceAcls["acls"][number]["entries"][number]) =>
    `#${e.index} ${e.body}${deciding?.verified && deciding.acl === aclName && deciding.index === e.index ? " — deciding entry (verified)" : ""}`;
  const names = [...acls.objects.map((o) => `object ${o}`), ...acls.object_groups.map((g) => `object-group ${g}`)];
  return (
    <div className={isIos ? "asa-controls ios-controls" : "asa-controls"}>
      {deciding && !deciding.verified && <p className="muted small" role="note">Traffic denied at {acls.device.toUpperCase()}; deciding ACL entry
        unverified{deciding.reason ? ` (${deciding.reason})` : ""}. Choose the entry below.</p>}
      <div className="field"><label htmlFor="chg-acl">{listWord}</label>
        <select id="chg-acl" className="select" value={aclName} onChange={(e) => set({ acl: e.target.value, entry_index: "", anchor_index: "" })}>
          <option value="">Choose…</option>{acls.acls.map((a) => <option key={a.name} value={a.name}>{a.name} · {applied(a)}</option>)}</select></div>
      <div className="field"><label htmlFor="chg-asa-op">Operation</label>
        <select id="chg-asa-op" className="select" value={op} onChange={(e) => set({ asa_operation: e.target.value,
            ...(e.target.value === "move_entry" ? { entry_index: f.move_index ?? "", target_index: deciding?.verified && deciding.index ? String(deciding.index) : "" }
               : e.target.value === "delete_entry" ? { entry_index: deciding?.verified && deciding.index ? String(deciding.index) : f.entry_index ?? "" } : {}) })}>
          <option value="delete_entry">Remove an entry</option><option value="insert_entry">Insert a narrow entry</option>
          <option value="move_entry">Move an entry above another</option><option value="set_action">Change action (permit/deny)</option></select></div>
      {op === "set_action" && <>
        <div className="field"><label htmlFor="chg-flip">Entry to change</label>
          <select id="chg-flip" className="select" value={f.entry_index ?? ""} onChange={(e) => set({ entry_index: e.target.value })}>
            <option value="">Choose…</option>{(acl?.entries ?? []).map((e) => <option key={e.index} value={e.index}>{entryLabel(e)}</option>)}</select></div>
        {(() => {
          const current = acl?.entries.find((e) => String(e.index) === f.entry_index);
          if (!current) return null;
          const next = oppositeAclAction(current.action);
          const changed = current.body.replace(/^(\d+\s+)?(permit|deny)\b/, (_m, seq: string | undefined) => `${seq ?? ""}${next}`);
          return <p className="muted small" role="note">Entry {current.index} becomes <code>{isIos ? changed : `access-list ${aclName} extended ${changed}`}</code></p>;
        })()}
      </>}
      {op === "move_entry" && <>
        <div className="field"><label htmlFor="chg-move">Entry to move</label>
          <select id="chg-move" className="select" value={f.entry_index ?? ""} onChange={(e) => set({ entry_index: e.target.value })}>
            <option value="">Choose…</option>{(acl?.entries ?? []).map((e) => <option key={e.index} value={e.index}>{`#${e.index} ${e.body}${order?.verified && order.later_permit?.index === e.index ? " — later permit that matches this flow (verified)" : ""}`}</option>)}</select></div>
        <div className="field"><label htmlFor="chg-target">Above entry</label>
          <select id="chg-target" className="select" value={f.target_index ?? ""} onChange={(e) => set({ target_index: e.target.value })}>
            <option value="">Choose…</option>{(acl?.entries ?? []).map((e) => <option key={e.index} value={e.index}>{entryLabel(e)}</option>)}</select></div>
      </>}
      {op === "delete_entry" && <div className="field"><label htmlFor="chg-entry">Entry to remove</label>
        <select id="chg-entry" className="select" value={f.entry_index ?? ""} onChange={(e) => set({ entry_index: e.target.value })}>
          <option value="">Choose…</option>{(acl?.entries ?? []).map((e) => <option key={e.index} value={e.index}>{entryLabel(e)}</option>)}</select></div>}
      {op === "insert_entry" && <>
        <div className="field"><label htmlFor="chg-position">Position</label>
          <select id="chg-position" className="select" value={f.position ?? "before"} onChange={(e) => set({ position: e.target.value })}>
            <option value="before">before entry</option><option value="after">after entry</option><option value="end">at the end</option></select></div>
        {(f.position ?? "before") !== "end" && <div className="field"><label htmlFor="chg-anchor">Relative to entry</label>
          <select id="chg-anchor" className="select" value={f.anchor_index ?? ""} onChange={(e) => set({ anchor_index: e.target.value })}>
            <option value="">Choose…</option>{(acl?.entries ?? []).map((e) => <option key={e.index} value={e.index}>{entryLabel(e)}</option>)}</select></div>}
        <div className="field"><label htmlFor="chg-new-action">New entry</label>
          <div className="asa-entry-row">
            <select id="chg-new-action" className="select" aria-label="Action" value={f.new_action ?? "permit"} onChange={(e) => set({ new_action: e.target.value })}>
              <option value="permit">permit</option><option value="deny">deny</option></select>
            <select className="select" aria-label="Protocol" value={f.new_protocol ?? "tcp"} onChange={(e) => set({ new_protocol: e.target.value })}>
              {acls.protocols.map((p) => <option key={p}>{p}</option>)}</select>
            <input className="select" aria-label="Source" list="asa-names" placeholder={isIos ? "host 192.168.80.3" : "host 172.16.20.3"} value={f.new_source ?? ""} onChange={(e) => set({ new_source: e.target.value })} />
            <input className="select" aria-label="Destination" list="asa-names" placeholder={isIos ? "host 192.168.100.3" : "object DMZ-WEB"} value={f.new_destination ?? ""} onChange={(e) => set({ new_destination: e.target.value })} />
            <input className="select" aria-label="Port" placeholder="443" value={f.new_port ?? ""} onChange={(e) => set({ new_port: e.target.value })} />
          </div>
          <datalist id="asa-names">{["any", ...names].map((n) => <option key={n} value={n} />)}</datalist>
          <small className="muted">Preview <code>{isIos ? "" : `access-list ${aclName || "NAME"} extended `}{f.new_action ?? "permit"} {f.new_protocol ?? "tcp"} {f.new_source || "SOURCE"} {f.new_destination || "DESTINATION"}{f.new_port ? ` eq ${f.new_port}` : ""}</code></small></div>
      </>}
    </div>
  );
}

export function Diff({ text }: { text: string }) {
  return (
    <pre className="diff" aria-label="Configuration diff">{text.split("\n").map((line, i) => {
      const cls = line.startsWith("+++") || line.startsWith("---") ? "diff-file" : line.startsWith("+") ? "diff-add"
        : line.startsWith("-") ? "diff-del" : line.startsWith("@@") ? "diff-hunk" : "";
      return <span key={i} className={cls}>{line}{"\n"}</span>;
    })}</pre>
  );
}
