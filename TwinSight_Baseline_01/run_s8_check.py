"""Isolated S8 experiment; place beside run_live_checks.py, not inside package/.

python run_s8_check.py --prepare-only  # create and inspect copies, no Batfish
python run_s8_check.py                 # prepare + run real Batfish checks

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
DEST = ROOT / "checks" / "s8_allow_all"


def digest_tree(path):
    return {p.relative_to(path).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(path.rglob('*')) if p.is_file()}


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


ADDRESS = '''    edit "all"
        set subnet 0.0.0.0 0.0.0.0
    next
'''
SERVICE = '''    edit "ALL"
        set protocol IP
        set protocol-number 0
    next
'''
POLICY = '''    edit 5
        set name "broad-internal-allow-all"
        set srcintf "vlan10" "vlan20" "vlan30" "vlan40"
        set dstintf "vlan10" "vlan20" "vlan30" "vlan40"
        set srcaddr "all"
        set dstaddr "all"
        set action accept
        set service "ALL"
        set schedule "always"
    next
'''


def config_blocks(text, section):
    # Scoped to the simple exported sections used in this validated fixture, not a general FortiOS parser.
    found = re.findall(r'^config ' + re.escape(section) + r'\n(.*?)^end\s*$', text, re.M | re.S)
    require(len(found) == 1, 'Expected one config section: ' + section)
    return [(m.group(1).strip().strip('"'), m.group(2))
            for m in re.finditer(r'^    edit ([^\n]+)\n(.*?)^    next[^\S\n]*$', found[0], re.M | re.S)]


def field(block, name):
    import shlex
    values = re.findall(r'^        set ' + re.escape(name) + r' ([^\n]+)$', block, re.M)
    return shlex.split(values[0]) if len(values) == 1 else []


def broad_rules(text):
    addresses = dict(config_blocks(text, 'firewall address'))
    services = dict(config_blocks(text, 'firewall service custom'))
    any_addresses = {name for name, block in addresses.items()
                     if field(block, 'subnet') == ['0.0.0.0', '0.0.0.0']}
    any_services = {name for name, block in services.items()
                    if field(block, 'protocol') == ['IP'] and field(block, 'protocol-number') == ['0']}
    findings = []
    for order, (policy_id, block) in enumerate(config_blocks(text, 'firewall policy'), start=1):
        src, dst, service = field(block, 'srcaddr'), field(block, 'dstaddr'), field(block, 'service')
        if (field(block, 'action') == ['accept'] and any(x in any_addresses for x in src)
                and any(x in any_addresses for x in dst) and any(x in any_services for x in service)):
            findings.append({'node': 'i-fw', 'policy_id': policy_id, 'name': field(block, 'name'),
                             'policy_order': order, 'source_interfaces': field(block, 'srcintf'),
                             'destination_interfaces': field(block, 'dstintf'),
                             'finding': 'Any IPv4 source/destination and all-IP service accepted within the listed interfaces.',
                             'coverage': 'Scoped config hygiene check, not a complete firewall audit or CIS benchmark.'})
    return findings


def prepare():
    path = SOURCE / 'configs/i-fw.cfg'
    require(path.is_file(), 'Put run_s8_check.py beside run_live_checks.py inside TwinSight_Baseline_01.')
    original = path.read_bytes()
    text = path.read_text(encoding='utf-8')
    policies = config_blocks(text, 'firewall policy')
    require(policies and policies[0][0] == '10' and all(p[0] != '5' for p in policies),
            'Expected original policies starting at 10 with ID 5 unused.')
    require('all' not in dict(config_blocks(text, 'firewall address')) and
            'ALL' not in dict(config_blocks(text, 'firewall service custom')),
            'Baseline already defines all/ALL; review definitions before preparing this fixture.')
    sep = b'\r\n' if b'\r\n' in original else b'\n'
    def insert_after(data, header, addition):
        marker = header.encode() + sep
        require(data.count(marker) == 1, 'Expected exactly one section header: ' + header)
        return data.replace(marker, marker + addition.encode().replace(b'\n', sep), 1)
    fixed = insert_after(original, 'config firewall address', ADDRESS)
    fixed = insert_after(fixed, 'config firewall service custom', SERVICE)
    broken = insert_after(fixed, 'config firewall policy', POLICY)
    # Keep support definitions in BOTH copies; only the first policy differs between them.
    rule_bytes = POLICY.encode().replace(b'\n', sep)
    require(broken.replace(rule_bytes, b'', 1) == fixed, 'Unexpected difference beyond broad rule.')
    before = digest_tree(SOURCE)
    require(len(list((SOURCE / 'configs').glob('*.cfg'))) == 12, 'Expected 12 configs.')
    require(len(json.loads((SOURCE / 'batfish/layer1_topology.json').read_text())['edges']) == 11, 'Expected 11 cables.')
    for variant, content in [('broken', broken), ('fixed', fixed)]:
        target = DEST / variant
        expected = dict(before)
        expected['configs/i-fw.cfg'] = hashlib.sha256(content).hexdigest()
        if target.exists():
            require(digest_tree(target) == expected, f'{target} differs from expected copy. Nothing overwritten.')
        else:
            shutil.copytree(SOURCE, target)
            (target / 'configs/i-fw.cfg').write_bytes(content)
            require(digest_tree(target) == expected, 'Copy verification failed.')
        # Existing policies must remain exactly as in baseline in both copies.
        returned = dict(config_blocks(content.decode().replace('\r\n', '\n'), 'firewall policy'))
        require(all(returned.get(pid) == block for pid, block in policies), 'Original firewall policies changed.')
        print('Ready:', target)
    require(digest_tree(SOURCE) == before, 'Baseline changed during preparation.')
    print('Verified: explicit all/ALL definitions in BOTH copies; only broken has first policy 5.')
    print('Scope: all IPv4 traffic BETWEEN vlan10, vlan20, vlan30 and vlan40; NOT every firewall interface.')
    print('Existing policies unchanged. Fixed removes policy 5 only; inert all/ALL objects remain.')
    print('Hand-built repair control, NOT an AI-generated candidate.')
    return before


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
    network = 'twinsight_s8_' + run_id.lower()
    report = {'scenario': 'S8', 'run_id': run_id, 'batfish_network': network,
              'scope': 'Selected forward probes and a scoped broad-rule hygiene check. Not all IPv4 traffic, entire subnets, sessions, live health or CIS compliance proof.',
              'repair_source': 'Hand-built removal of policy 5, not an LLM proposal', 'snapshots': {}, 'passed': False}
    outdir = ROOT / 'tests/s8_results'
    outdir.mkdir(parents=True, exist_ok=True)
    outpath = outdir / (run_id + '.json')
    checks = []
    try:
        bf = Session(host=os.environ.get('BATFISH_HOST', 'localhost'))
        bf.set_network(network)
        for variant in ['broken', 'fixed']:
            print('\nLoading S8 ' + variant + '...')
            data = report['snapshots'][variant] = {}
            bf.init_snapshot(str(DEST / variant), name=variant, overwrite=False)
            bf.set_snapshot(variant)
            gate(bf, data)
            config = (DEST / variant / 'configs/i-fw.cfg').read_text(encoding='utf-8')
            hygiene = broad_rules(config)
            data['hygiene_findings'] = hygiene
            hygiene_ok = ([h['policy_id'] for h in hygiene] == ['5'] and hygiene[0]['policy_order'] == 1
                          if variant == 'broken' else not hygiene)
            checks.append(bool(hygiene_ok))
            print('  Broad-rule hygiene:', 'policy 5 first' if hygiene else 'no broad rule found',
                  'PASS' if hygiene_ok else 'REVIEW')
            # Requirement ID, source, destination, start, protocol, port, firewall ingress/egress.
            probes = [
                ('REQ-07', '10.10.20.10', '10.10.30.10', 'hr-pc', 'TCP', 22, 'vlan20', 'vlan30'),
                ('REQ-08', '10.10.10.10', '10.10.40.10', 'it-pc', 'TCP', 1433, 'vlan10', 'vlan40'),
                ('REQ-08', '10.10.20.10', '10.10.40.10', 'hr-pc', 'TCP', 1433, 'vlan20', 'vlan40'),
                ('REQ-08', '10.10.10.10', '10.10.40.10', 'it-pc', 'UDP', 53, 'vlan10', 'vlan40'),
                ('REQ-08', '10.10.10.10', '10.10.40.10', 'it-pc', 'ICMP', None, 'vlan10', 'vlan40'),
                ('REQ-16', '10.10.20.10', '10.10.10.10', 'hr-pc', 'ICMP', None, 'vlan20', 'vlan10'),
                ('REQ-17', '10.10.10.21', '10.10.30.10', '@enter(i-fw[vlan10])', 'TCP', 22, 'vlan10', 'vlan30')]
            data['forbidden_flow_probes'] = []
            shared_evidence = []
            for req, src, dst, start, proto, port, ingress, egress in probes:
                kw = dict(srcIps=src, dstIps=dst, ipProtocols=[proto])
                if port is not None:
                    kw['dstPorts'] = str(port)
                headers = HeaderConstraints(**kw)
                rows = frame(bf, 'reachability', pathConstraints=PathConstraints(startLocation=start),
                             headers=headers, actions='success,failure')
                traces = [t for _, row in rows.iterrows() for t in row['Traces']]
                dispositions = sorted({str(t.disposition) for t in traces})
                expected = 'ACCEPTED' if variant == 'broken' else 'DENIED_OUT'
                flow_ok = dispositions == [expected]
                checks.append(flow_ok)
                policy = frame(bf, 'testFilters', nodes='i-fw', filters='@out(' + egress + ')',
                               startLocation='@enter(i-fw[' + ingress + '])', headers=headers)
                policy_rows = policy.to_dict(orient='records')
                action = 'PERMIT' if variant == 'broken' else 'DENY'
                policy_ok = bool(policy_rows) and all(str(r.get('Action', '')).upper() == action for r in policy_rows)
                if variant == 'broken':
                    policy_ok = policy_ok and all(re.search(r'Matched policy named[^\n]*?:\s*5\b', str(r.get('Trace', ''))) for r in policy_rows)
                checks.append(bool(policy_ok))
                record = {'requirement_id': req, 'src': src, 'dst': dst, 'protocol': proto, 'port': port,
                          'start_location': start, 'coverage': 'one firewall-ingress sample' if req == 'REQ-17' else 'exact modelled endpoint forward probe',
                          'actual': dispositions, 'expected_test_disposition': expected, 'test_passed': flow_ok,
                          'requirement_observation': 'VIOLATED by this permitted probe' if dispositions == ['ACCEPTED'] else
                              'No violation observed in this probe' if dispositions == ['DENIED_OUT'] else 'REVIEW',
                          'rows': rows.to_dict(orient='records'), 'traces': [str(t) for t in traces],
                          'policy_evidence': policy_rows, 'policy_check_passed': bool(policy_ok)}
                data['forbidden_flow_probes'].append(record)
                print(' ', req, src + ' -> ' + dst, proto + '/' + str(port or '-'), dispositions,
                      'PASS (expected test behavior)' if flow_ok and policy_ok else 'REVIEW')
                print('   ', record['requirement_observation'])
                if req == 'REQ-07':
                    print('\n'.join(str(t) for t in traces))
                    print(policy.to_string(index=False))
                if variant == 'broken' and flow_ok and policy_ok:
                    shared_evidence.append({'requirement_id': req, 'src': src, 'dst': dst, 'protocol': proto, 'port': port})
            if shared_evidence:
                data['shared_evidence_groups'] = [{'snapshot': variant, 'node': 'i-fw', 'policy_id': '5',
                    'requirement_ids': sorted({r['requirement_id'] for r in shared_evidence}),
                    'probes': shared_evidence, 'meaning': 'These tested violations share matched policy 5. No inferred grouping of other causes.'}]
                print('  Shared matched-policy evidence: policy 5 on I-FW ->', data['shared_evidence_groups'][0]['requirement_ids'])
            # Required connections must remain usable after removing the blanket rule.
            data['required_flow_controls'] = []
            for req, src, dst, start, port in [
                ('REQ-05', '10.10.30.10', '10.10.40.10', 'app-s', 1433),
                ('REQ-06', '10.10.10.10', '10.10.30.10', 'it-pc', 22),
                ('REQ-03', '10.10.20.10', '10.10.50.10', 'hr-pc', 443)]:
                rows = frame(bf, 'reachability', pathConstraints=PathConstraints(startLocation=start),
                             headers=HeaderConstraints(srcIps=src, dstIps=dst, ipProtocols=['TCP'], dstPorts=str(port)),
                             actions='success,failure')
                traces = [t for _, row in rows.iterrows() for t in row['Traces']]
                dispositions = sorted({str(t.disposition) for t in traces})
                ok = dispositions == ['ACCEPTED']
                checks.append(ok)
                data['required_flow_controls'].append({'requirement_id': req, 'src': src, 'dst': dst, 'port': port,
                    'actual': dispositions, 'passed': ok, 'rows': rows.to_dict(orient='records'), 'traces': [str(t) for t in traces]})
                print(' ', req, 'required connection:', dispositions, 'PASS' if ok else 'REVIEW')
        report['passed'] = bool(checks) and all(checks)
    except Exception as exc:
        report['error'] = type(exc).__name__ + ': ' + str(exc)
        print('CHECK INCOMPLETE:', report['error'])
    finally:
        report['baseline_unchanged'] = digest_tree(SOURCE) == baseline_hashes
        if not report['baseline_unchanged']:
            report['passed'] = False
        outpath.write_text(json.dumps(report, indent=2, default=str), encoding='utf-8')
        print('\nSaved evidence:', outpath)
        print('Baseline unchanged:', report['baseline_unchanged'])
        print('Overall:', 'PASS' if report['passed'] else 'NOT CONFIRMED / REVIEW')
        print(report['scope'])
        print('PASS means the experiment matched expectations; the broken rule violates the tested deny requirements.')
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
