"""Check how well Batfish understands ANY snapshot folder, then run one traffic test.

This is a standalone diagnostic, not part of the prototype. It is the seed of the
new app's "package check". It needs the Batfish container running and pybatfish
installed (your .venv has it).

    python check_snapshot.py vlan_ok
    python check_snapshot.py vlan_trunk_missing
    python check_snapshot.py <folder> --src 10.20.10.20 --dst 10.20.20.10 --start pc-a

Folder layout Batfish expects (the inner 'configs' folder is required):
    <folder>/configs/<device>.cfg
    <folder>/batfish/layer1_topology.json     (optional: which port is cabled to which)
"""
import argparse
import json
import os
import sys

NETWORK = "twinsight_baseline_diagnostic"   # its own network, so it never touches the prototype's
DEFAULT_START = "pc-a"                                  # traffic starts at PC-A itself (modeled as a tiny device)
ROUTER_START = "@enter(rtr-01[GigabitEthernet0/0.10])"   # the router's VLAN 10 side


def ask(bf, name, **kw):
    """Run a Batfish question by name. Returns (table, problem). One missing or
    failing question never stops the report."""
    q = getattr(bf.q, name, None)
    if q is None:
        return None, f"question '{name}' is not available in this pybatfish version"
    try:
        ans = q(**kw).answer()
        if not hasattr(ans, "frame"):
            return None, f"no table returned: {ans}"
        return ans.frame(), None
    except Exception as exc:  # noqa: BLE001
        return None, f"{type(exc).__name__}: {exc}"


def show(bf, title, name, cols=None, **kw):
    print(f"\n=== {title}  [{name}] ===")
    frame, problem = ask(bf, name, **kw)
    if problem:
        print("  could not run:", problem)
        return None
    if frame is None or len(frame) == 0:
        print("  (nothing reported)")
        return frame
    if cols:
        keep = [c for c in cols if c in frame.columns]
        frame = frame[keep] if keep else frame
    print(frame.to_string(index=False, max_colwidth=70))
    return frame


def traffic_test(bf, label, src, dst, start, port):
    """Run one reachability test. If Batfish answers with something other than a
    table (it did on the first real run), print what it said instead of crashing."""
    from pybatfish.datamodel import HeaderConstraints, PathConstraints
    print(f"\n=== {label}: {src} -> {dst} TCP/{port}, entering at {start} ===")
    try:
        headers = HeaderConstraints(srcIps=src, dstIps=dst, ipProtocols=["TCP"], dstPorts=port)
        ans = bf.q.reachability(pathConstraints=PathConstraints(startLocation=start),
                                headers=headers, actions="success,failure").answer()
    except Exception as exc:  # noqa: BLE001
        print("  could not run:", f"{type(exc).__name__}: {exc}")
        return False
    if not hasattr(ans, "frame"):
        print("  Batfish answered, but not with a table.")
        try:
            msgs = [e.get("answer") for e in ans.get("answerElements", []) if isinstance(e, dict) and e.get("answer")]
        except Exception:  # noqa: BLE001
            msgs = []
        if msgs:
            print("  Batfish says:", "; ".join(str(m) for m in msgs))
        else:
            try:
                text = json.dumps(ans, indent=2, default=str)
            except Exception:  # noqa: BLE001
                text = str(ans)
            print("  " + text[:2000].replace("\n", "\n  "))
        return False
    frame = ans.frame()
    if frame.empty:
        print("  Batfish returned no flow at all.")
        return False
    traces = frame.iloc[0]["Traces"]
    print("  Flow:", frame.iloc[0]["Flow"])
    print("  DISPOSITION(S):", sorted({str(t.disposition) for t in traces}))
    print()
    print("\n\n".join(str(t) for t in traces))
    return True


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("folder")
    ap.add_argument("--src", default="10.20.10.20", help="source IP of the test traffic (PC-A)")
    ap.add_argument("--dst", default="10.20.20.10", help="destination IP (the server in the other VLAN)")
    ap.add_argument("--start", default=DEFAULT_START, help="where the traffic enters the network")
    ap.add_argument("--port", default="443")
    args = ap.parse_args()

    path = os.path.abspath(args.folder)
    if not os.path.isdir(os.path.join(path, "configs")):
        sys.exit(f"{path} has no 'configs' subfolder. Batfish needs <folder>/configs/<device>.cfg")

    try:
        from pybatfish.client.session import Session
        bf = Session(host=os.environ.get("BATFISH_HOST", "localhost"))
        bf.set_network(NETWORK)
        name = os.path.basename(path)
        bf.init_snapshot(path, name=name, overwrite=True)
        bf.set_snapshot(name)
    except ModuleNotFoundError as exc:
        sys.exit(f"{exc}\n-> pybatfish is not installed in this Python. Activate your .venv first.")
    except Exception as exc:  # noqa: BLE001
        sys.exit(f"Could not load the snapshot into Batfish: {type(exc).__name__}: {exc}\n"
                 "-> Is the container running? Try: docker ps   (then: docker start batfish)")

    print(f"Snapshot: {name}")
    show(bf, "1. Did Batfish read each file?", "fileParseStatus")
    show(bf, "2. Lines Batfish warned about", "parseWarning", ["Filename", "Line", "Text", "Comment"])
    show(bf, "3. Lines unrecognized or unsupported (initIssues)", "initIssues", ["Nodes", "Type", "Details", "Line_Text"])
    show(bf, "4. Cabling Batfish read from layer1_topology.json", "userProvidedLayer1Edges")
    show(bf, "5. VLANs Batfish sees on the switch", "switchedVlanProperties")
    show(bf, "6. Interfaces", "interfaceProperties",
         ["Interface", "Active", "Primary_Address", "Switchport", "Switchport_Mode", "Access_VLAN", "Allowed_VLANs", "Encapsulation_VLAN"])
    show(bf, "7. Layer 3 links Batfish inferred", "layer3Edges")

    ok = traffic_test(bf, "8. Traffic test", args.src, args.dst, args.start, args.port)
    if not ok and args.start == DEFAULT_START:
        print("\nSecond try from the router's VLAN 10 side. This checks a shorter path:"
              " router -> trunk -> the server's VLAN.")
        traffic_test(bf, "8b. Traffic test", args.src, args.dst, ROUTER_START, args.port)
    print("\nTip: run the other snapshot and compare table 6 (Allowed_VLANs) and the disposition(s).")

if __name__ == "__main__":
    main()
