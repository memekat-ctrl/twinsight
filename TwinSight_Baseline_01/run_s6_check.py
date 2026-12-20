"""Isolated S6 experiment; place beside run_live_checks.py, not inside package/.

python run_s6_check.py --prepare-only  # create and inspect copies, no Batfish
python run_s6_check.py                 # prepare + run real Batfish checks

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
PACKAGE = ROOT / "package"
DEST = ROOT / "checks" / "s6_service_stopped"


def digest_tree(path):
    return {p.relative_to(path).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(path.rglob('*')) if p.is_file()}


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def service_key(row):
    return (row.get('asset_id'), row.get('service'), row.get('protocol'), row.get('port'))


def evaluate_service(requirement, document):
    """Interpret supplied records only; no probes or live-service claims."""
    result = {'requirement_id': requirement['id'], 'asset_id': requirement['asset_id'],
              'status': 'UNKNOWN', 'evidence': None, 'reason': ''}
    if document is None:
        result['reason'] = 'Service evidence file missing.'
        return result
    if not isinstance(document, dict) or document.get('schema_version') != 1 or not isinstance(document.get('records'), list):
        result['reason'] = 'Missing or invalid service-record schema.'
        return result
    matches = [row for row in document['records'] if isinstance(row, dict) and service_key(row) == service_key(requirement)]
    if len(matches) != 1:
        result['reason'] = 'No matching record.' if not matches else 'Duplicate records; no unambiguous observation.'
        return result
    row = matches[0]
    result['evidence'] = row
    state = row.get('state')
    listening = row.get('listening')
    if state not in {'running', 'stopped'} or type(listening) is not bool:
        result['reason'] = 'Unknown state or missing/non-boolean listening observation.'
        return result
    try:
        observed = datetime.fromisoformat(row.get('observed_at', '').replace('Z', '+00:00'))
        if observed.tzinfo is None or observed.utcoffset() is None:
            raise ValueError('Timezone required')
    except (AttributeError, TypeError, ValueError):
        result['reason'] = 'Missing/invalid observation timestamp or timezone.'
        return result
    if state == 'stopped' and listening:
        result['reason'] = 'Conflicting evidence: service stopped but listening recorded true.'
        return result
    matches_expected = (state == requirement.get('expected_state') and listening == requirement.get('expected_listening'))
    result['status'] = 'MET' if matches_expected else 'VIOLATED'
    result['reason'] = ('Service recorded as running and listening at snapshot time.' if matches_expected else
                        'Service recorded as stopped at snapshot time.' if state == 'stopped' else
                        'Service recorded running but not listening on the required endpoint.')
    return result


def prepare():
    require((PACKAGE / 'network/configs/p-fw.cfg').is_file(),
            'Put run_s6_check.py beside run_live_checks.py in TwinSight_Baseline_01.')
    path = PACKAGE / 'evidence/services.json'
    document = json.loads(path.read_text(encoding='utf-8'))
    reqdoc = json.loads((PACKAGE / 'requirements.json').read_text(encoding='utf-8'))
    requirements = reqdoc.get('services', [])
    require(len(requirements) == 3, 'Expected three reviewed service requirements.')
    web = [r for r in requirements if r.get('id') == 'SVC-01']
    require(len(web) == 1 and service_key(web[0]) == ('web-s', 'web', 'TCP', 443),
            'SVC-01 differs from reviewed design.')
    require(all(evaluate_service(r, document)['status'] == 'MET' for r in requirements),
            'Baseline service evidence must satisfy the three service expectations.')
    records = [r for r in document['records'] if service_key(r) == service_key(web[0])]
    require(len(records) == 1, 'Expected one baseline WEB-S service record.')
    import copy
    changed = copy.deepcopy(document)
    record = next(r for r in changed['records'] if service_key(r) == service_key(web[0]))
    record['state'] = 'stopped'
    record['listening'] = False
    before = digest_tree(PACKAGE)
    require(len(list((PACKAGE / 'network/configs').glob('*.cfg'))) == 12, 'Expected 12 configs.')
    require(len(json.loads((PACKAGE / 'network/batfish/layer1_topology.json').read_text())['edges']) == 11,
            'Expected 11 cables.')
    for variant in ['broken', 'fixed']:
        target = DEST / variant
        content = ((json.dumps(changed, indent=2) + '\n').encode('utf-8') if variant == 'broken' else path.read_bytes())
        expected = dict(before)
        expected['evidence/services.json'] = hashlib.sha256(content).hexdigest()
        if target.exists():
            require(digest_tree(target) == expected, f'{target} differs from expected copy. Nothing overwritten.')
        else:
            shutil.copytree(PACKAGE, target)
            (target / 'evidence/services.json').write_bytes(content)
            require(digest_tree(target) == expected, 'Copy verification failed.')
        require(digest_tree(target / 'network') == digest_tree(PACKAGE / 'network'),
                'Network configs/cabling must remain identical in both copies.')
        print('Ready:', target)
    require(digest_tree(PACKAGE) == before, 'Baseline package changed.')
    print('Verified: both network folders identical to baseline. Only broken WEB-S record says stopped/not listening.')
    print('Fixed is a RUNNING-RECORD CONTROL, not proof a real service was restarted.')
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
    network = 'twinsight_s6_' + run_id.lower()
    report = {'scenario': 'S6', 'run_id': run_id, 'batfish_network': network,
              'scope': 'Synthetic recorded service observations plus three exact modelled forward flows. No live service test or restart, session or whole-subnet proof.',
              'control': 'Fixed is an input-record control, not a deployed repair or simulated application restart.',
              'snapshots': {}, 'passed': False}
    outdir = ROOT / 'tests/s6_results'
    outdir.mkdir(parents=True, exist_ok=True)
    outpath = outdir / (run_id + '.json')
    checks = []
    try:
        bf = Session(host=os.environ.get('BATFISH_HOST', 'localhost'))
        bf.set_network(network)
        for variant in ['broken', 'fixed']:
            print('\nLoading S6 ' + variant + ' (healthy network configs)...')
            data = report['snapshots'][variant] = {}
            package = DEST / variant
            # Only network/ goes to Batfish. Status records are interpreted separately by Python.
            bf.init_snapshot(str(package / 'network'), name=variant, overwrite=False)
            bf.set_snapshot(variant)
            gate(bf, data)
            data['flows'] = []
            for req, start, src in [('REQ-01', 'ext-pc', '203.0.113.10'),
                                    ('REQ-02', 'it-pc', '10.10.10.10'),
                                    ('REQ-03', 'hr-pc', '10.10.20.10')]:
                rows = frame(bf, 'reachability', pathConstraints=PathConstraints(startLocation=start),
                             headers=HeaderConstraints(srcIps=src, dstIps='10.10.50.10', ipProtocols=['TCP'], dstPorts='443'),
                             actions='success,failure')
                traces = [t for _, row in rows.iterrows() for t in row['Traces']]
                dispositions = sorted({str(t.disposition) for t in traces})
                ok = dispositions == ['ACCEPTED']
                checks.append(ok)
                data['flows'].append({'requirement': req, 'src': src, 'dst': '10.10.50.10',
                                      'protocol': 'TCP', 'port': 443, 'actual': dispositions, 'passed': ok,
                                      'rows': rows.to_dict(orient='records'), 'traces': [str(t) for t in traces]})
                print(' ', req, start + ' -> WEB-S TCP/443:', dispositions, 'PASS' if ok else 'REVIEW')
                if req == 'REQ-01':
                    print('\n'.join(str(t) for t in traces))
            reqs = json.loads((package / 'requirements.json').read_text(encoding='utf-8'))['services']
            evidence = json.loads((package / 'evidence/services.json').read_text(encoding='utf-8'))
            findings = [evaluate_service(r, evidence) for r in reqs]
            data['service_checks'] = findings
            for finding in findings:
                expected = 'VIOLATED' if variant == 'broken' and finding['requirement_id'] == 'SVC-01' else 'MET'
                ok = finding['status'] == expected
                checks.append(ok)
                finding['expected_test_status'] = expected
                finding['test_passed'] = ok
                print(' ', finding['requirement_id'], finding['asset_id'], 'record:', finding['status'],
                      'PASS' if ok else 'REVIEW', '-', finding['reason'])
            webfinding = next(f for f in findings if f['requirement_id'] == 'SVC-01')
            if all(f['passed'] for f in data['flows']) and webfinding['status'] == 'VIOLATED':
                data['observation'] = 'The tested network flows reach WEB-S, but its supplied service record says stopped at snapshot time. Report the recorded service issue separately from network reachability.'
            elif all(f['passed'] for f in data['flows']) and webfinding['status'] == 'MET':
                data['observation'] = 'The tested network flows reach WEB-S and the supplied record says running/listening. This does not prove a real HTTPS application works.'
            else:
                data['observation'] = 'Not all expected evidence confirmed. Review the separate network and service results.'
            print('  Observation:', data['observation'])
        # Missing/ambiguous evidence controls are evaluated in memory; no extra package copies.
        reqs = json.loads((PACKAGE / 'requirements.json').read_text())['services']
        web = next(r for r in reqs if r['id'] == 'SVC-01')
        evidence = json.loads((PACKAGE / 'evidence/services.json').read_text())
        import copy
        missing_record = copy.deepcopy(evidence)
        missing_record['records'] = [r for r in missing_record['records'] if service_key(r) != service_key(web)]
        duplicate = copy.deepcopy(evidence)
        duplicate['records'].append(copy.deepcopy(next(r for r in evidence['records'] if service_key(r) == service_key(web))))
        controls = [('missing file', None), ('missing WEB-S record', missing_record), ('duplicate WEB-S records', duplicate)]
        report['unknown_evidence_controls'] = []
        for label, doc in controls:
            result = evaluate_service(web, doc)
            ok = result['status'] == 'UNKNOWN'
            checks.append(ok)
            report['unknown_evidence_controls'].append({'case': label, 'result': result, 'passed': ok})
            print(' ', label + ':', result['status'], 'PASS' if ok else 'REVIEW')
        report['passed'] = bool(checks) and all(checks)
    except Exception as exc:
        report['error'] = type(exc).__name__ + ': ' + str(exc)
        print('CHECK INCOMPLETE:', report['error'])
    finally:
        report['baseline_unchanged'] = digest_tree(PACKAGE) == baseline_hashes
        if not report['baseline_unchanged']:
            report['passed'] = False
        outpath.write_text(json.dumps(report, indent=2, default=str), encoding='utf-8')
        print('\nSaved evidence:', outpath)
        print('Baseline package unchanged:', report['baseline_unchanged'])
        print('Overall:', 'PASS' if report['passed'] else 'NOT CONFIRMED / REVIEW')
        print(report['scope'])
        print('PASS means test expectations matched. The broken record still violates SVC-01.')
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
