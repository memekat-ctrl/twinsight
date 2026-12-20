"""Isolated S7 experiment; place beside run_live_checks.py, not inside package/.

python run_s7_check.py --prepare-only  # create and inspect copies, no Batfish
python run_s7_check.py                 # prepare + run real Batfish checks

No LLM, credentials or live firewall access. Does not import existing scripts.
"""
import argparse
import difflib
import hashlib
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
DEST = ROOT / "checks" / "s7_port_shutdown"


def digest_tree(path):
    return {p.relative_to(path).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(path.rglob('*')) if p.is_file()}


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def prepare():
    path = SOURCE / 'configs/sw2.cfg'
    require(path.is_file(), 'Put run_s7_check.py beside run_live_checks.py inside TwinSight_Baseline_01.')
    original = path.read_bytes()
    text = path.read_text(encoding='utf-8')
    match = re.search(r'^interface GigabitEthernet0/2\n.*?(?=^!|^interface |^end)', text, re.M | re.S)
    require(match is not None, 'SW2 DB-S access interface missing.')
    block = match.group()
    require(' description DB-S\n' in block and ' switchport mode access\n' in block and
            ' switchport access vlan 40\n' in block and block.count(' no shutdown\n') == 1,
            'DB-S access interface differs from reviewed baseline.')
    sep = b'\r\n' if b'\r\n' in original else b'\n'
    old = block.encode().replace(b'\n', sep)
    new = old.replace(b' no shutdown' + sep, b' shutdown' + sep, 1)
    require(original.count(old) == 1, 'Cannot safely locate DB-S interface block.')
    broken = original.replace(old, new, 1)
    before = digest_tree(SOURCE)
    require(len(list((SOURCE / 'configs').glob('*.cfg'))) == 12, 'Expected 12 configs.')
    require(len(json.loads((SOURCE / 'batfish/layer1_topology.json').read_text())['edges']) == 11,
            'Expected 11 cables.')
    for variant, content in [('broken', broken), ('fixed', original)]:
        target = DEST / variant
        expected = dict(before)
        expected['configs/sw2.cfg'] = hashlib.sha256(content).hexdigest()
        if target.exists():
            require(digest_tree(target) == expected, f'{target} differs from expected copy. Nothing overwritten.')
        else:
            shutil.copytree(SOURCE, target)
            (target / 'configs/sw2.cfg').write_bytes(content)
            require(digest_tree(target) == expected, 'Copy verification failed.')
        print('Ready:', target)
    require(digest_tree(SOURCE) == before, 'Baseline changed during preparation.')
    print('Verified: only SW2 Gi0/2 changed from no shutdown to shutdown; trunk VLANs stay 30,40.')
    print('Fixed is a hand-built no-shutdown repair control, NOT an AI-generated candidate.')
    return before


def vlan_values(value):
    """Support returned sets/lists or the normal Batfish string such as 30,40."""
    if isinstance(value, (set, list, tuple)):
        return {int(v) for v in value}
    text = str(value).strip()
    if not text:
        return set()
    require(re.fullmatch(r'\d+(?:-\d+)?(?:,\s*\d+(?:-\d+)?)*', text) is not None,
            'Unrecognised Allowed_VLANs representation: ' + text)
    result = set()
    for token in text.split(','):
        ends = token.strip().split('-')
        first, last = int(ends[0]), int(ends[-1])
        require(1 <= first <= last <= 4094, 'Invalid VLAN range: ' + token)
        result.update(range(first, last + 1))
    return result


def link_evidence(bf, data, variant):
    interfaces = frame(bf, 'interfaceProperties', excludeShutInterfaces=False)
    switched = frame(bf, 'switchedVlanProperties')
    edges = frame(bf, 'layer3Edges')
    for name, table in [('interfaces', interfaces), ('switched_vlans', switched), ('layer3_edges', edges)]:
        data[name] = table.to_dict(orient='records')
    cols = [c for c in ['Interface', 'Active', 'Admin_Up', 'Switchport_Mode', 'Access_VLAN', 'Allowed_VLANs', 'Encapsulation_VLAN'] if c in interfaces.columns]
    print('\n  Interface evidence:\n' + interfaces[cols].to_string(index=False))
    print('\n  Switched VLAN evidence:\n' + switched.to_string(index=False))
    print('\n  Layer 3 links:\n' + edges.to_string(index=False))
    require('Interface' in interfaces.columns, 'Interface table missing identifiers.')
    rows = interfaces.to_dict(orient='records')
    def get_interface(name):
        matching = [r for r in rows if str(r['Interface']).lower() == name.lower()]
        require(len(matching) == 1, 'Expected exactly one interface row: ' + name)
        return matching[0]
    trunk = get_interface('sw2[GigabitEthernet0/24]')
    db_port = get_interface('sw2[GigabitEthernet0/2]')
    actual_vlans = vlan_values(trunk.get('Allowed_VLANs'))
    expected_vlans = {30, 40}
    active = lambda row: str(row.get('Active')).lower() == 'true'
    trunk_ok = (actual_vlans == expected_vlans and active(trunk)
                and str(trunk.get('Switchport_Mode')).upper() == 'TRUNK')
    require('Admin_Up' in interfaces.columns, 'Interface table lacks Admin_Up; inspect installed Batfish output.')
    expected_active = variant == 'fixed'
    admin_value = str(db_port.get('Admin_Up')).lower()
    active_value = str(db_port.get('Active')).lower()
    access_ok = (str(db_port.get('Access_VLAN')) in {'40', '40.0'} and
                 admin_value == str(expected_active).lower() and
                 active_value == str(expected_active).lower())
    config_text = (DEST / variant / 'configs/sw2.cfg').read_text(encoding='utf-8')
    config_match = re.search(r'^interface GigabitEthernet0/2\n.*?(?=^!|^interface |^end)', config_text, re.M | re.S)
    command = ' no shutdown' if expected_active else ' shutdown'
    config_ok = bool(config_match and command in config_match.group().splitlines())
    data['db_port_configuration_block'] = config_match.group() if config_match else None
    data['configuration_command_confirmed'] = config_ok
    require('Interface' in edges.columns and 'Remote_Interface' in edges.columns,
            'Layer 3 link table missing expected columns.')
    pair = {'i-fw[vlan40]', 'db-s[gigabitethernet0/0]'}
    relevant_edges = [r for r in edges.to_dict(orient='records')
                      if {str(r['Interface']).lower(), str(r['Remote_Interface']).lower()} == pair]
    has_edge = bool(relevant_edges)
    expected_edge = variant == 'fixed'
    data['link_checks'] = {'trunk_vlans': sorted(actual_vlans), 'trunk_active_and_expected_vlans': trunk_ok,
                           'db_access_port_expected_state_vlan40': access_ok, 'expected_db_port_active': expected_active, 'observed_admin_up': db_port.get('Admin_Up'), 'observed_active': db_port.get('Active'), 'i_fw_to_db_l3_link_present': has_edge,
                           'expected_l3_link_present': expected_edge, 'matching_edges': relevant_edges}
    print('  SW2 trunk VLANs:', sorted(actual_vlans), 'PASS' if trunk_ok else 'REVIEW')
    print('  DB-S port Admin_Up:', db_port.get('Admin_Up'), 'Active:', db_port.get('Active'), 'PASS' if access_ok else 'REVIEW')
    print('  SW2 Gi0/2 configuration:', command.strip(), 'PASS' if config_ok else 'REVIEW')
    print('  I-FW VLAN40 <-> DB-S inferred link:', 'present' if has_edge else 'absent',
          'PASS' if has_edge == expected_edge else 'REVIEW')
    return trunk_ok and access_ok and config_ok and has_edge == expected_edge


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
    network = 'twinsight_s7_' + run_id.lower()
    report = {'scenario': 'S7', 'run_id': run_id, 'batfish_network': network,
              'scope': 'Selected modelled forward flows, trunk and inferred-link evidence. No live link/service health, session or full-subnet proof.',
              'repair_source': 'Hand-built no-shutdown repair control; not an LLM proposal', 'snapshots': {}, 'passed': False}
    result_dir = ROOT / 'tests/s7_results'
    result_dir.mkdir(parents=True, exist_ok=True)
    result_path = result_dir / (run_id + '.json')
    checks = []
    try:
        bf = Session(host=os.environ.get('BATFISH_HOST', 'localhost'))
        bf.set_network(network)
        for variant in ['broken', 'fixed']:
            print('\nLoading S7 ' + variant + ' into separate Batfish network...')
            data = report['snapshots'][variant] = {}
            bf.init_snapshot(str(DEST / variant), name=variant, overwrite=False)
            bf.set_snapshot(variant)
            gate(bf, data)
            physical_ok = link_evidence(bf, data, variant)
            checks.append(physical_ok)
            flows = [
                ('REQ-05 APP-S -> DB-S', '10.10.30.10', '10.10.40.10', 'app-s', 1433,
                 'NEIGHBOR_UNREACHABLE' if variant == 'broken' else 'ACCEPTED'),
                ('REQ-04 WEB-S -> APP-S', '10.10.50.10', '10.10.30.10', 'web-s', 8443, 'ACCEPTED'),
                ('REQ-06 IT-PC -> APP-S SSH', '10.10.10.10', '10.10.30.10', 'it-pc', 22, 'ACCEPTED'),
                ('REQ-07 HR-PC -> APP-S SSH', '10.10.20.10', '10.10.30.10', 'hr-pc', 22, 'DENIED_OUT')]
            data['flows'] = []
            for label, src, dst, start, port, expected in flows:
                rows = frame(bf, 'reachability', pathConstraints=PathConstraints(startLocation=start),
                             headers=HeaderConstraints(srcIps=src, dstIps=dst, ipProtocols=['TCP'], dstPorts=str(port)),
                             actions='success,failure')
                traces = [t for _, row in rows.iterrows() for t in row['Traces']]
                dispositions = sorted({str(t.disposition) for t in traces})
                ok = dispositions == [expected]
                data['flows'].append({'label': label, 'src': src, 'dst': dst, 'protocol': 'TCP', 'port': port,
                                      'start_location': start, 'expected': expected, 'actual': dispositions,
                                      'passed': ok, 'rows': rows.to_dict(orient='records'), 'traces': [str(t) for t in traces]})
                checks.append(ok)
                print(' ', label + ':', dispositions, 'PASS' if ok else 'REVIEW')
                if label.startswith('REQ-05'):
                    main_ok = ok
                    print('\n'.join(str(t) for t in traces))
            policies = frame(bf, 'testFilters', nodes='i-fw', filters='@out(vlan40)',
                             startLocation='@enter(i-fw[vlan30])',
                             headers=HeaderConstraints(srcIps='10.10.30.10', dstIps='10.10.40.10',
                                                       ipProtocols=['TCP'], dstPorts='1433'))
            policy_rows = policies.to_dict(orient='records')
            data['policy_evidence'] = policy_rows
            policy_ok = bool(policy_rows) and all(str(r.get('Action', '')).upper() == 'PERMIT' and
                re.search(r'Matched policy named[^\n]*?:\s*40\b', str(r.get('Trace', ''))) for r in policy_rows)
            data['policy_40_still_permits'] = bool(policy_ok)
            checks.append(bool(policy_ok))
            print('\n  Firewall policy evidence:\n' + policies.to_string(index=False))
            print('  Policy 40 still permits APP-S -> DB-S:', 'PASS' if policy_ok else 'REVIEW')
            if physical_ok and main_ok and policy_ok:
                observation = ('SW2 Gi0/2 is administratively shut down in the config and inactive in the model; trunk VLAN 40 is present, but the I-FW-to-DB inferred link is absent and the permitted flow cannot reach DB-S.'
                               if variant == 'broken' else 'Restoring no shutdown on SW2 Gi0/2 makes the port active, restores the inferred I-FW-to-DB link and APP-S reaches DB-S.')
            else:
                observation = 'Cause not confirmed by all required evidence; review raw results.'
            data['supported_observation'] = observation
            print('  Observation:', observation)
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
        print('PASS means the test behaved as expected; the broken snapshot violates REQ-05.')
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
