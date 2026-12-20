import pytest
from app.services.compliance import catalog, version
from app.services.compliance.runner import assess_device
from app.services.compliance.asa import run_check

ASA = 'ASA Version 9.1(5)16\nhostname renamed-security-device\n'
PROFILE = catalog.get_profile('asa-91-compat-v1')
GOOD = ['no service password-recovery', 'aaa local authentication attempts max-fail 3', 'ssh version 2',
        'ssh scopy enable', 'console timeout 5', 'ssh timeout 5', 'logging enable', 'logging timestamp']
BAD = ['service password-recovery', 'aaa local authentication attempts max-fail 8', 'ssh version 1',
       'no ssh scopy enable', 'console timeout 0', 'ssh timeout 30', 'no logging enable', 'no logging timestamp']

@pytest.mark.parametrize('index', range(8))
def test_asa_explicit_pass_fail_missing_and_conflict(index):
    rid=PROFILE['recommendations'][index]; c=PROFILE['criteria'][rid]
    assert run_check(rid,ASA+GOOD[index],c).verdict == 'pass'
    assert run_check(rid,ASA+BAD[index],c).verdict == 'fail'
    assert run_check(rid,ASA,c).verdict == 'unknown'
    assert run_check(rid,ASA+GOOD[index]+'\n'+BAD[index],c).verdict == 'unknown'
    assert run_check(rid,ASA+'context other\n'+GOOD[index],c).verdict == 'unknown'
    assert run_check(rid,ASA+' '+GOOD[index],c).verdict == 'unknown'

def test_vendor_and_version_isolation():
    assert version.version_tuple('9.1(5)16') == (9,1,5,16)
    assert assess_device({'id':'edge-bravo'},ASA+'\n'.join(GOOD),PROFILE)['scope']['status']=='assessed'
    assert all(r['verdict']=='pass' for r in assess_device({},ASA+'\n'.join(GOOD),PROFILE)['results'])
    for text in [ASA.replace('9.1(5)16','9.8(4)'), 'version 15.2\nhostname not-asa\n', ASA+'context second\n']:
        result=assess_device({},text,PROFILE)
        assert not result['results'] or all(r['verdict']=='unknown' for r in result['results'])
    assert assess_device({'software':{'vendor':'fortinet','product':'fortios','version':'9.1'}},ASA,PROFILE)['scope']['status']=='not_assessed'
    assert assess_device({'ip':'192.0.2.8'},ASA,PROFILE)['scope']['reason_code']=='endpoint_standin'

def test_fortios60_uses_published_cis_controls_without_custom_criteria():
    p=catalog.get_profile('cis-fgt-controls-fortios60-v1')
    source=catalog.get_profile('cis-fgt-7.2-expanded-v1')
    d=catalog.describe_profile(p)
    assert p['reference']==source['reference']
    assert p['criteria']==source['criteria']
    assert p['recommendations']==source['recommendations']
    assert d['reference']['publisher']=='Center for Internet Security'
    assert {r['level'] for r in d['recommendations']}=={1,2}
    assert p['applies_to']['basis']==('Selected CIS FortiGate controls applied to FortiOS 6.0.3. Source benchmark targets '
                                      'newer firmware; compatibility verified per supported control.')
    fv=d['firmware_verification']
    assert fv['firmware']=='FortiOS 6.0' and fv['not_assessed']=={}
    assert set(fv['controls'])==set(p['recommendations'])
    assert all(c['status']=='verified' and c['documents'] and all(u.startswith('https://docs.fortinet.com/document/fortigate/6.0.') for u in c['documents'])
               for c in fv['controls'].values())

def test_invalid_numeric_and_toggle_forms_are_unknown():
    for rid in PROFILE['recommendations']:
        c=PROFILE['criteria'][rid]
        assert run_check(rid,ASA+c['command']+' nonsense',c).verdict=='unknown'

def test_password_preparation_preserves_evidence_and_refuses_unknown_forms():
    from app.services.preparation import prepare_text
    text='config system password-policy\n set status enable\n set minimum-length 12\nend\n'
    prepared, excluded, _, reason=prepare_text(text)
    assert excluded and reason is None
    assert len(prepared.splitlines())==len(text.splitlines())
    assert 'minimum-length 12' in text and 'minimum-length' not in prepared
    for changed in [text.replace('12','banana'),text.replace('12','256'),text.replace('end',' set unsupported enable\nend')]:
        assert prepare_text(changed)[0]==changed
