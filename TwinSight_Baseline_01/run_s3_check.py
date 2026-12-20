"""Isolated S3 experiment; place beside run_live_checks.py, not inside package/.

python run_s3_check.py --prepare-only  # create and inspect copies, no Batfish
python run_s3_check.py                 # prepare + run real Batfish checks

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
DEST = ROOT / "checks" / "s3_broad_ssh"


def digest_tree(path):
    return {p.relative_to(path).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(path.rglob('*')) if p.is_file()}


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def policy50(text):
    section = text.split('config firewall policy\n')
    require(len(section) == 2, 'Expected exactly one firewall policy section.')
    hits = list(re.finditer(r'^    edit 50\s*\n.*?^    next\s*$', section[1], re.M | re.S))
    require(len(hits) == 1, 'Expected exactly one policy 50.')
    block = hits[0].group()
    for field in ['set srcintf "vlan10"', 'set dstintf "vlan30"',
                  'set srcaddr "IT-PC"', 'set dstaddr "APP-S"',
                  'set service "SSH_22"', 'set action accept']:
        require(field in block, 'Baseline differs from the reviewed S3 design: ' + field)
    return block


def prepare():
    require((SOURCE / 'configs' / 'i-fw.cfg').is_file(),
            'Put run_s3_check.py inside TwinSight_Baseline_01, beside run_live_checks.py.')
    original = (SOURCE / 'configs' / 'i-fw.cfg').read_text(encoding='utf-8')
    block = policy50(original)
    broken = original.replace(block, block.replace('set srcaddr "IT-PC"', 'set srcaddr "IT-NET"', 1), 1)
    changes = [line for line in difflib.unified_diff(original.splitlines(), broken.splitlines())
               if line.startswith(('+', '-')) and not line.startswith(('+++', '---'))]
    require(changes == ['-        set srcaddr "IT-PC"', '+        set srcaddr "IT-NET"'],
            'S3 must change only policy 50 source.')
    baseline_hashes = digest_tree(SOURCE)
    require(len(list((SOURCE / 'configs').glob('*.cfg'))) == 12, 'Expected 12 baseline device configs.')
    edges = json.loads((SOURCE / 'batfish' / 'layer1_topology.json').read_text(encoding='utf-8'))['edges']
    require(len(edges) == 11, 'Expected 11 baseline physical cables.')
    for name, text in [('broken', broken), ('fixed', original)]:
        target = DEST / name
        expected = dict(baseline_hashes)
        # read_text normalises newlines; copies below preserve source bytes except the changed source.
        source_bytes = (SOURCE / 'configs' / 'i-fw.cfg').read_bytes()
        if name == 'broken':
            old_bytes = block.encode()
            sep = b'\r\n' if b'\r\n' in source_bytes else b'\n'
            old_bytes = old_bytes.replace(b'\n', sep)
            new_bytes = old_bytes.replace(b'set srcaddr "IT-PC"', b'set srcaddr "IT-NET"', 1)
            require(source_bytes.count(old_bytes) == 1, 'Cannot safely locate policy 50 bytes.')
            content = source_bytes.replace(old_bytes, new_bytes, 1)
        else:
            content = source_bytes
        expected['configs/i-fw.cfg'] = hashlib.sha256(content).hexdigest()
        if target.exists():
            require(digest_tree(target) == expected,
                    f'{target} already exists with different files. Nothing overwritten; keep it and choose a new test folder.')
        else:
            try:
                shutil.copytree(SOURCE, target)
                (target / 'configs' / 'i-fw.cfg').write_bytes(content)
                require(digest_tree(target) == expected, 'Copy verification failed.')
            except Exception:
                # Do not delete a partial directory: retain it for inspection.
                raise
        print('Ready:', target)
    require(digest_tree(SOURCE) == baseline_hashes, 'Baseline changed during preparation.')
    print('Verified: broken differs from baseline only by policy 50 source; fixed matches baseline exactly.')
    print('Fixed is a hand-built repair control, NOT an AI-generated candidate.')
    return baseline_hashes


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
    network = 'twinsight_s3_' + run_id.lower()
    report = {'scenario': 'S3', 'run_id': run_id, 'batfish_network': network,
              'scope': 'Exact modelled endpoint forward flows plus THREE other IT source addresses starting at I-FW ingress. Not full-subnet, sessions or live SSH-service proof.',
              'repair_source': 'Hand-built repair control; not an LLM proposal', 'snapshots': {}, 'passed': False}
    result_dir = ROOT / 'tests' / 's3_results'
    result_dir.mkdir(parents=True, exist_ok=True)
    result_path = result_dir / (run_id + '.json')
    passed = []
    try:
        bf = Session(host=os.environ.get('BATFISH_HOST', 'localhost'))
        bf.set_network(network)
        for variant in ['broken', 'fixed']:
            print('\nLoading S3 ' + variant + ' into separate Batfish network...')
            data = report['snapshots'][variant] = {}
            bf.init_snapshot(str(DEST / variant), name=variant, overwrite=False)
            bf.set_snapshot(variant)
            gate(bf, data)
            flows = [
                ('REQ-06: IT-PC SSH remains allowed', '10.10.10.10', '10.10.30.10', 'it-pc', 22, 'ACCEPTED', 'modelled endpoint to endpoint'),
                ('REQ-07: HR SSH remains denied', '10.10.20.10', '10.10.30.10', 'hr-pc', 22, 'DENIED_OUT', 'modelled endpoint to endpoint'),
                ('REQ-05: APP-S database access preserved', '10.10.30.10', '10.10.40.10', 'app-s', 1433, 'ACCEPTED', 'modelled endpoint to endpoint'),
            ]
            for ip in ['10.10.10.21', '10.10.10.50', '10.10.10.200']:
                flows.append(('REQ-17 other IT source ' + ip, ip, '10.10.30.10', '@enter(i-fw[vlan10])', 22,
                              'ACCEPTED' if variant == 'broken' else 'DENIED_OUT',
                              'sample: firewall ingress to destination, not a separately modelled PC path'))
            data['flows'] = []
            for label, src, dst, start, port, expected, coverage in flows:
                headers = HeaderConstraints(srcIps=src, dstIps=dst, ipProtocols=['TCP'], dstPorts=str(port))
                rows = frame(bf, 'reachability', pathConstraints=PathConstraints(startLocation=start),
                             headers=headers, actions='success,failure')
                traces = [t for _, row in rows.iterrows() for t in row['Traces']]
                dispositions = sorted({str(t.disposition) for t in traces})
                ok = dispositions == [expected]
                passed.append(ok)
                evidence = {'label': label, 'src': src, 'dst': dst, 'protocol': 'TCP', 'port': port,
                            'start_location': start, 'coverage': coverage,
                            'expected': expected, 'actual': dispositions, 'passed': ok,
                            'rows': rows.to_dict(orient='records'), 'traces': [str(t) for t in traces]}
                data['flows'].append(evidence)
                print(' ', label + ':', dispositions, 'PASS' if ok else 'FAIL / REVIEW')
                if src == '10.10.10.21':
                    print('\n'.join(str(t) for t in traces))
                # Pin EXACT source IP: explain the SSH policy for IT-PC and every sampled IT source.
                if dst == '10.10.30.10' and src.startswith('10.10.10.'):
                    policies = frame(bf, 'testFilters', nodes='i-fw', filters='@out(vlan30)',
                                     startLocation='@enter(i-fw[vlan10])', headers=headers)
                    policy_rows = policies.to_dict(orient='records')
                    evidence['policy_evidence'] = policy_rows
                    print('\n  Firewall policy check for ' + src + ':\n' + policies.to_string(index=False))
                    action = 'PERMIT' if expected == 'ACCEPTED' else 'DENY'
                    action_ok = bool(policy_rows) and all(str(r.get('Action', '')).upper() == action for r in policy_rows)
                    # Permitted SSH MUST be attributed to policy 50. Fixed other-host denial may be default deny;
                    # never invent a denying policy ID from a filter line number.
                    policy50_required = action == 'PERMIT'
                    id_ok = all(re.search(r'Matched policy named[^\n]*?:\s*50\b', str(r.get('Trace', '')))
                                for r in policy_rows) if policy50_required else True
                    evidence['policy_check_passed'] = bool(action_ok and id_ok)
                    passed.append(evidence['policy_check_passed'])
                    print('  Exact firewall decision:', 'PASS' if evidence['policy_check_passed'] else 'REVIEW')
            data['requirement_observation'] = {
                'REQ-06': 'compare exact IT-PC endpoint result above',
                'REQ-17': 'VIOLATED by sampled allowed sources' if variant == 'broken' else 'NO VIOLATION in three tested ingress samples; not full-subnet proof'}
        report['passed'] = bool(passed) and all(passed)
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
        print('Important: PASS means the S3 experiment behaved as expected. The BROKEN snapshot violates REQ-17.')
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
