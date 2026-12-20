"""Isolated S4 experiment; place beside run_live_checks.py, not inside package/.

python run_s4_check.py --prepare-only  # create and inspect copies, no Batfish
python run_s4_check.py                 # prepare + run real Batfish checks

No LLM, credentials or live firewall access. Does not import existing scripts.
"""
import argparse
import difflib
import hashlib
import ipaddress
import json
import os
import re
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

ROOT = Path(__file__).resolve().parent
SOURCE = ROOT / "package" / "network"
DEST = ROOT / "checks" / "s4_missing_route"


def digest_tree(path):
    return {p.relative_to(path).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(path.rglob('*')) if p.is_file()}


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def prepare():
    path = SOURCE / 'configs' / 'p-fw.cfg'
    require(path.is_file(), 'Put run_s4_check.py beside run_live_checks.py in TwinSight_Baseline_01.')
    text = path.read_text(encoding='utf-8')
    sections = text.split('config router static\n')
    require(len(sections) == 2, 'Expected one static-route section.')
    section = sections[1].split('\nend', 1)[0]
    blocks = re.findall(r'^    edit [^\n]+\n.*?^    next[^\S\n]*\n?', section + '\n', re.M | re.S)
    matches = [b for b in blocks if 'set dst 10.10.30.0 255.255.255.0' in b]
    require(len(matches) == 1, 'Expected one application-subnet static route.')
    block = matches[0]
    require('set gateway 10.0.0.6' in block and 'set device "port2"' in block,
            'Application route differs from reviewed design.')
    require(any('set dst 0.0.0.0 0.0.0.0' in b and 'set gateway 10.0.0.1' in b and
                'set device "port1"' in b for b in blocks), 'Expected default route via RT1 port1.')
    source_bytes = path.read_bytes()
    sep = b'\r\n' if b'\r\n' in source_bytes else b'\n'
    old = block.encode().replace(b'\n', sep)
    require(source_bytes.count(old) == 1, 'Cannot safely locate exact route block.')
    broken_bytes = source_bytes.replace(old, b'', 1)
    # Verify the change is EXACTLY deletion of one route block, not edits elsewhere.
    require(source_bytes == broken_bytes[:source_bytes.index(old)] + old + broken_bytes[source_bytes.index(old):],
            'Unexpected edit beyond removal of one route block.')
    before = digest_tree(SOURCE)
    require(len(list((SOURCE / 'configs').glob('*.cfg'))) == 12, 'Expected 12 configs.')
    edges = json.loads((SOURCE / 'batfish/layer1_topology.json').read_text(encoding='utf-8'))['edges']
    require(len(edges) == 11, 'Expected 11 cables.')
    for variant, content in [('broken', broken_bytes), ('fixed', source_bytes)]:
        target = DEST / variant
        expected = dict(before)
        expected['configs/p-fw.cfg'] = hashlib.sha256(content).hexdigest()
        if target.exists():
            require(digest_tree(target) == expected, f'{target} differs from expected copy. Nothing overwritten.')
        else:
            shutil.copytree(SOURCE, target)
            (target / 'configs/p-fw.cfg').write_bytes(content)
            require(digest_tree(target) == expected, 'Copy verification failed.')
        print('Ready:', target)
    require(digest_tree(SOURCE) == before, 'Baseline changed during preparation.')
    print('Verified: only P-FW route 10.10.30.0/24 removed; fixed matches baseline exactly.')
    print('Fixed is a hand-built route repair control, NOT an AI-generated candidate.')
    return before


def route_evidence(bf, data, variant):
    routes = frame(bf, 'routes', nodes='p-fw')
    data['p_fw_routes'] = routes.to_dict(orient='records')
    print('\n  P-FW routing table:\n' + routes.to_string(index=False))
    require('Network' in routes.columns and 'VRF' in routes.columns, 'Routes table lacks Network/VRF; review output.')
    # FortiOS uses root:0 here; Cisco often uses default. Never assume a name.
    vrfs = sorted({str(v) for v in routes['VRF'] if str(v).strip()})
    require(len(vrfs) == 1,
            'Expected a single P-FW VRF in this test; multiple VRFs require explicit ingress-to-VRF mapping. Found: ' + str(vrfs))
    actual_vrf = vrfs[0]
    data['route_vrf'] = actual_vrf
    print('  Routing table selected from Batfish:', actual_vrf)
    matches = []
    for row in routes.to_dict(orient='records'):
        if str(row['VRF']) != actual_vrf:
            continue
        prefix = ipaddress.ip_network(str(row['Network']), strict=False)
        if prefix.version == 4 and ipaddress.ip_address('10.10.30.10') in prefix:
            matches.append((prefix.prefixlen, row))
    require(matches, 'No route covering APP-S found in P-FW routing table.')
    best_length = max(length for length, _ in matches)
    best = [row for length, row in matches if length == best_length]
    expected_prefix = '0.0.0.0/0' if variant == 'broken' else '10.10.30.0/24'
    expected_hop = '10.0.0.1' if variant == 'broken' else '10.0.0.6'
    ok = all(str(r['Network']) == expected_prefix and
             re.search(r'(?<![\d.])' + re.escape(expected_hop) + r'(?![\d.])',
                       str(r.get('Next_Hop_IP', '')) + ' ' + str(r.get('Next_Hop', '')))
             for r in best)
    data['longest_matching_routes_to_app'] = best
    data['route_evidence_passed'] = bool(ok)
    print('  Longest matching route to APP-S:', ', '.join(str(r['Network']) for r in best),
          'PASS' if ok else 'REVIEW')
    return bool(ok)


def pfw_trace_sections(traces):
    result = []
    for trace in traces:
        text = str(trace)
        parts = re.split(r'(?m)^\s*\d+\.\s+node:\s*', text)
        result.extend(p for p in parts[1:] if p.splitlines()[0].strip() == 'p-fw')
    return result


def frame(bf, question, **kwargs):
    answer = getattr(bf.q, question)(**kwargs).answer()
    require(hasattr(answer, 'frame'), f'{question}: Batfish did not return a table.')
    return answer.frame()


def gate(bf, records):
    status = frame(bf, 'fileParseStatus')
    warnings = frame(bf, 'parseWarning')
    issues = frame(bf, 'initIssues')
    cables = frame(bf, 'userProvidedLayer1Edges')
    for name, data in [('fileParseStatus', status), ('parseWarning', warnings),
                       ('initIssues', issues), ('userProvidedLayer1Edges', cables)]:
        records[name] = data.to_dict(orient='records')
    require(len(status) == 12, 'Expected all 12 device configs to be read.')
    require(all(str(x) in {'PASSED', 'PARTIALLY_UNRECOGNIZED'} for x in status['Status']),
            'A config did not parse successfully; inspect the report.')
    require(len(cables) == 11, 'Expected 11 physical cables; traffic tests stopped.')
    bad = []
    for data, text_col, detail_col in [(warnings, 'Text', 'Comment'), (issues, 'Line_Text', 'Details')]:
        for row in data.to_dict(orient='records'):
            text = str(row.get(text_col, '')).strip()
            details = str(row.get(detail_col, '')).lower()
            known = text == 'set schedule "always"' and 'syntax is unrecognized' in details
            if not known:
                bad.append(row)
    records['unexpected_issues'] = bad
    require(not bad, 'Unexpected parsing/conversion issue. Analysis stopped; see saved report.')
    print('  Package gate: 12 configs, 11 cables; only known schedule warnings allowed.')


def run(baseline_hashes):
    from pybatfish.client.session import Session
    from pybatfish.datamodel import HeaderConstraints, PathConstraints
    run_id = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ') + '_' + uuid4().hex[:8]
    network = 'twinsight_s4_' + run_id.lower()
    report = {'scenario': 'S4', 'run_id': run_id, 'batfish_network': network,
              'scope': 'Selected modelled forward flows. Not sessions, return-path, full-subnet or live-service proof.',
              'repair_source': 'Hand-built route repair control; not an LLM proposal', 'snapshots': {}, 'passed': False}
    result_dir = ROOT / 'tests' / 's4_results'
    result_dir.mkdir(parents=True, exist_ok=True)
    result_path = result_dir / (run_id + '.json')
    checks = []
    try:
        bf = Session(host=os.environ.get('BATFISH_HOST', 'localhost'))
        bf.set_network(network)
        for variant in ['broken', 'fixed']:
            print('\nLoading S4 ' + variant + ' into separate Batfish network...')
            data = report['snapshots'][variant] = {}
            bf.init_snapshot(str(DEST / variant), name=variant, overwrite=False)
            bf.set_snapshot(variant)
            gate(bf, data)
            checks.append(route_evidence(bf, data, variant))
            flows = [
                ('REQ-04 WEB-S -> APP-S', '10.10.50.10', '10.10.30.10', 'web-s', 8443,
                 'failure observed, exact disposition not predetermined' if variant == 'broken' else 'ACCEPTED'),
                ('REQ-02 IT-PC -> WEB-S', '10.10.10.10', '10.10.50.10', 'it-pc', 443, 'ACCEPTED'),
                ('REQ-05 APP-S -> DB-S', '10.10.30.10', '10.10.40.10', 'app-s', 1433, 'ACCEPTED'),
                ('REQ-07 HR-PC SSH denied', '10.10.20.10', '10.10.30.10', 'hr-pc', 22, 'DENIED_OUT')]
            data['flows'] = []
            for label, src, dst, start, port, expected in flows:
                rows = frame(bf, 'reachability', pathConstraints=PathConstraints(startLocation=start),
                             headers=HeaderConstraints(srcIps=src, dstIps=dst, ipProtocols=['TCP'], dstPorts=str(port)),
                             actions='success,failure')
                traces = [t for _, row in rows.iterrows() for t in row['Traces']]
                dispositions = sorted({str(t.disposition) for t in traces})
                is_main = label.startswith('REQ-04')
                known_failures = {'DENIED_OUT', 'DENIED_IN', 'NO_ROUTE', 'LOOP', 'NEIGHBOR_UNREACHABLE', 'NULL_ROUTED'}
                ok = (bool(dispositions) and set(dispositions).issubset(known_failures)
                      if is_main and variant == 'broken' else dispositions == [expected])
                evidence = {'label': label, 'src': src, 'dst': dst, 'protocol': 'TCP', 'port': port,
                            'start_location': start, 'expected': expected, 'actual': dispositions,
                            'passed': bool(ok), 'rows': rows.to_dict(orient='records'),
                            'traces': [str(t) for t in traces]}
                data['flows'].append(evidence)
                print(' ', label + ':', dispositions, 'PASS' if ok else 'REVIEW')
                checks.append(bool(ok))
                if is_main:
                    print('\n'.join(str(t) for t in traces))
                    sections = pfw_trace_sections(traces)
                    interface = 'port1' if variant == 'broken' else 'port2'
                    # Demand the observed P-FW forwarding step; RIB choice alone does not prove the flow used it.
                    observed = [re.findall(r'Forwarded out interface:\s*([^\s,)]+)', p) for p in sections]
                    forwarded = bool(observed) and all(ports == [interface] for ports in observed)
                    data['p_fw_observed_egress_interfaces'] = observed
                    data['p_fw_forwarding_observed'] = forwarded
                    checks.append(forwarded)
                    print('  Observed P-FW egress ' + interface + ':', 'PASS' if forwarded else 'REVIEW')
            # Is the intended web-to-app permit still present? Test on intended egress, independently
            # from routing. This is local policy evidence, not proof of end-to-end success.
            intended = frame(bf, 'testFilters', nodes='p-fw', filters='@out(port2)',
                             startLocation='@enter(p-fw[port3])',
                             headers=HeaderConstraints(srcIps='10.10.50.10', dstIps='10.10.30.10',
                                                       ipProtocols=['TCP'], dstPorts='8443'))
            policy_rows = intended.to_dict(orient='records')
            data['intended_egress_policy_evidence'] = policy_rows
            policy_ok = bool(policy_rows) and all(str(r.get('Action', '')).upper() == 'PERMIT' and
                re.search(r'Matched policy named[^\n]*?:\s*30\b', str(r.get('Trace', ''))) for r in policy_rows)
            data['policy_30_still_permits_on_port2'] = bool(policy_ok)
            checks.append(bool(policy_ok))
            print('\n  Intended port2 policy evidence:\n' + intended.to_string(index=False))
            print('  Intended policy 30 unchanged and permitting:', 'PASS' if policy_ok else 'REVIEW')
            if data['route_evidence_passed'] and data['p_fw_forwarding_observed']:
                data['supported_routing_observation'] = (
                    'P-FW lacks the application /24 route and forwards this flow toward RT1 via port1 using its default route.'
                    if variant == 'broken' else
                    'Restored application /24 route forwards this flow toward I-FW via port2.')
                print('  Routing observation:', data['supported_routing_observation'])
            else:
                data['supported_routing_observation'] = 'Not confirmed; review actual route and trace evidence.'
        report['passed'] = bool(checks) and all(checks)
    except Exception as exc:
        report['error'] = type(exc).__name__ + ': ' + str(exc)
        print('CHECK INCOMPLETE:', report['error'])
    finally:
        report['baseline_unchanged'] = digest_tree(SOURCE) == baseline_hashes
        if not report['baseline_unchanged']:
            report['passed'] = False
        result_path.write_text(json.dumps(report, indent=2, default=str), encoding='utf-8')
        print('\nSaved evidence:', result_path)
        print('Baseline unchanged:', report['baseline_unchanged'])
        print('Overall:', 'PASS' if report['passed'] else 'NOT CONFIRMED / REVIEW')
        print(report['scope'])
        print('PASS means the scenario behaved as expected, not that the broken configuration is healthy.')
    return 0 if report['passed'] else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--prepare-only', action='store_true')
    args = parser.parse_args()
    before = prepare()
    if args.prepare_only:
        print('Preparation complete. No Batfish call made.')
        return 0
    return run(before)


if __name__ == '__main__':
    try:
        sys.exit(main())
    except Exception as exc:
        print('STOPPED:', type(exc).__name__ + ': ' + str(exc))
        sys.exit(2)
