"""Isolated S2 experiment; place beside run_live_checks.py, not inside package/.

python run_s2_check.py --prepare-only  # create and inspect copies, no Batfish
python run_s2_check.py                 # prepare + run real Batfish checks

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
DEST = ROOT / "checks" / "s2_required_access"


def digest_tree(path):
    return {p.relative_to(path).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(path.rglob('*')) if p.is_file()}


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def policy40(text):
    section = text.split('config firewall policy\n')
    require(len(section) == 2, 'Expected exactly one firewall policy section.')
    hits = list(re.finditer(r'^    edit 40\s*\n.*?^    next\s*$', section[1], re.M | re.S))
    require(len(hits) == 1, 'Expected exactly one policy 40.')
    block = hits[0].group()
    for field in ['set srcintf "vlan30"', 'set dstintf "vlan40"',
                  'set srcaddr "APP-S"', 'set dstaddr "DB-S"',
                  'set service "SQL_1433"', 'set action accept']:
        require(field in block, 'Baseline differs from the reviewed S2 design: ' + field)
    return block


def prepare():
    require((SOURCE / 'configs' / 'i-fw.cfg').is_file(),
            'Put run_s2_check.py inside TwinSight_Baseline_01, beside run_live_checks.py.')
    original = (SOURCE / 'configs' / 'i-fw.cfg').read_text(encoding='utf-8')
    block = policy40(original)
    broken = original.replace(block, block.replace('set action accept', 'set action deny', 1), 1)
    changes = [line for line in difflib.unified_diff(original.splitlines(), broken.splitlines())
               if line.startswith(('+', '-')) and not line.startswith(('+++', '---'))]
    require(changes == ['-        set action accept', '+        set action deny'],
            'S2 must change only policy 40 action.')
    baseline_hashes = digest_tree(SOURCE)
    require(len(list((SOURCE / 'configs').glob('*.cfg'))) == 12, 'Expected 12 baseline device configs.')
    edges = json.loads((SOURCE / 'batfish' / 'layer1_topology.json').read_text(encoding='utf-8'))['edges']
    require(len(edges) == 11, 'Expected 11 baseline physical cables.')
    for name, text in [('broken', broken), ('fixed', original)]:
        target = DEST / name
        expected = dict(baseline_hashes)
        # read_text normalises newlines; copies below preserve source bytes except the changed action.
        source_bytes = (SOURCE / 'configs' / 'i-fw.cfg').read_bytes()
        if name == 'broken':
            old_bytes = block.encode()
            sep = b'\r\n' if b'\r\n' in source_bytes else b'\n'
            old_bytes = old_bytes.replace(b'\n', sep)
            new_bytes = old_bytes.replace(b'set action accept', b'set action deny', 1)
            require(source_bytes.count(old_bytes) == 1, 'Cannot safely locate policy 40 bytes.')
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
    print('Verified: broken differs from baseline only by policy 40 action; fixed matches baseline exactly.')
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
    bf = Session(host=os.environ.get('BATFISH_HOST', 'localhost'))
    # Unique network prevents replacing baseline/prototype snapshots, including older S2 runs.
    network = 'twinsight_s2_' + run_id.lower()
    bf.set_network(network)
    report = {'scenario': 'S2', 'run_id': run_id, 'batfish_network': network,
              'scope': 'Selected modelled forward flows only; no sessions, whole-subnet or service-health proof.',
              'repair_source': 'Hand-built control; not an LLM proposal', 'snapshots': {}, 'passed': False}
    result_dir = ROOT / 'tests' / 's2_results'
    result_dir.mkdir(parents=True, exist_ok=True)
    result_path = result_dir / (run_id + '.json')
    passed = []
    try:
        for variant in ['broken', 'fixed']:
            print('\nLoading S2 ' + variant + ' into separate Batfish network...')
            data = report['snapshots'][variant] = {}
            bf.init_snapshot(str(DEST / variant), name=variant, overwrite=False)
            bf.set_snapshot(variant)
            gate(bf, data)
            flows = [('APP-S database access', '10.10.30.10', '10.10.40.10', 'app-s', 1433,
                      'DENIED_OUT' if variant == 'broken' else 'ACCEPTED'),
                     ('HR still denied database access', '10.10.20.10', '10.10.40.10', 'hr-pc', 1433, 'DENIED_OUT'),
                     ('IT-PC keeps application SSH', '10.10.10.10', '10.10.30.10', 'it-pc', 22, 'ACCEPTED')]
            data['flows'] = []
            for label, src, dst, start, port, expected in flows:
                headers = HeaderConstraints(srcIps=src, dstIps=dst, ipProtocols=['TCP'], dstPorts=str(port))
                rows = frame(bf, 'reachability', pathConstraints=PathConstraints(startLocation=start),
                             headers=headers, actions='success,failure')
                traces = [t for _, row in rows.iterrows() for t in row['Traces']]
                dispositions = sorted({str(t.disposition) for t in traces})
                ok = dispositions == [expected]
                passed.append(ok)
                data['flows'].append({'label': label, 'src': src, 'dst': dst, 'protocol': 'TCP', 'port': port,
                                      'expected': expected, 'actual': dispositions, 'passed': ok,
                                      'rows': rows.to_dict(orient='records'), 'traces': [str(t) for t in traces]})
                print(' ', label + ':', dispositions, 'PASS' if ok else 'FAIL / REVIEW')
                if label == 'APP-S database access':
                    print('\n'.join(str(t) for t in traces))
            # Same precise flow, checked locally at the firewall to identify the matched policy.
            policies = frame(bf, 'testFilters', nodes='i-fw', filters='@out(vlan40)',
                             startLocation='@enter(i-fw[vlan30])',
                             headers=HeaderConstraints(srcIps='10.10.30.10', dstIps='10.10.40.10',
                                                       ipProtocols=['TCP'], dstPorts='1433'))
            data['policy_evidence'] = policies.to_dict(orient='records')
            print('\n  Matched-policy evidence:\n' + policies.to_string(index=False))
            action = 'DENY' if variant == 'broken' else 'PERMIT'
            # Evidence must name policy 40, not just a generated filter line number.
            policy_ok = not policies.empty and all(
                str(row.get('Action', '')).upper() == action and
                re.search(r'Matched policy named[^\n]*?:\s*40\b', str(row.get('Trace', '')))
                for row in data['policy_evidence'])
            data['policy_40_confirmed'] = bool(policy_ok)
            passed.append(bool(policy_ok))
            print('  Policy 40 identification:', 'PASS' if policy_ok else 'REVIEW (not confirmed; inspect raw evidence)')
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
