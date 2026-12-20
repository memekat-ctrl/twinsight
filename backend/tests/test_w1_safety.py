"""Apply transaction safety and persistent service projection provenance."""
import io
import json
import zipfile
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from pathlib import Path

import pytest
from sqlalchemy import select, func

from app.models import AnalysisRun, Candidate, Snapshot, TwinVersion, User
from app.services import analysis
from app.services.twin import apply_candidate, TwinError
from tests.test_analysis_api import fake  # noqa: F401
from tests.test_twin import start, simulated, finding_of, no_shut
from tests.test_simulation_api import analysed, shut_package


def setup_apply(client, make_user, fake):
    headers, snapshot, run = start(client, make_user, fake)
    cid = simulated(client, headers, finding_of(client, run), no_shut('GigabitEthernet0/2'))
    return headers, snapshot, cid


def test_busy_apply_changes_nothing(client, make_user, fake, db_factory, settings):
    headers, snapshot, cid = setup_apply(client, make_user, fake)
    with db_factory() as db:
        candidate = db.get(Candidate, cid)
        db.add(AnalysisRun(snapshot_id=snapshot['id'], kind='original', status='running',
                           started_by=candidate.created_by, batfish_network='busy-test', batfish_snapshot='original'))
        db.commit()
    before = client.get(f"/snapshots/{snapshot['id']}/versions").json()
    response = client.post(f'/candidates/{cid}/apply', headers=headers)
    assert response.status_code == 409
    assert client.get(f"/snapshots/{snapshot['id']}/versions").json() == before
    assert not list((Path(settings.data_dir) / 'versions').glob('*/package'))


def test_run_creation_failure_rolls_back_everything(client, make_user, fake, db_factory, settings, monkeypatch):
    _, snapshot, cid = setup_apply(client, make_user, fake)
    with db_factory() as db:
        old_active = db.get(Snapshot, snapshot['id']).active_version_id
        count = db.scalar(select(func.count()).select_from(AnalysisRun))
        candidate = db.get(Candidate, cid)
        user = db.get(User, candidate.created_by)
        def fail(*args, **kwargs):
            raise analysis.AnalysisError('injected run creation failure')
        monkeypatch.setattr(analysis, 'create_run', fail)
        with pytest.raises(analysis.AnalysisError, match='injected'):
            apply_candidate(db, settings, candidate, user)
        assert db.get(Snapshot, snapshot['id']).active_version_id == old_active
        assert db.scalar(select(func.count()).select_from(TwinVersion)) == 1
        assert db.scalar(select(func.count()).select_from(AnalysisRun)) == count
    assert not list((Path(settings.data_dir) / 'versions').glob('*/package'))


def test_concurrent_apply_creates_only_one_version_and_run(client, make_user, fake, db_factory, settings):
    _, snapshot, cid = setup_apply(client, make_user, fake)
    barrier = Barrier(2)
    def attempt():
        with db_factory() as db:
            candidate = db.get(Candidate, cid)
            user = db.get(User, candidate.created_by)
            barrier.wait(timeout=10)
            try:
                version, run = apply_candidate(db, settings, candidate, user)
                return version.id, run.id
            except TwinError:
                return None
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _: attempt(), range(2)))
    assert sum(r is not None for r in results) == 1
    with db_factory() as db:
        assert db.scalar(select(func.count()).select_from(TwinVersion)) == 2
        assert len(list(db.scalars(select(AnalysisRun).where(AnalysisRun.status == 'queued')))) == 1
    assert len(list((Path(settings.data_dir) / 'versions').glob('*/package'))) == 1


@pytest.mark.parametrize('asset,service,port', [('srv-1', 'web', 443), ('node-z9', 'ledger', 9443)])
def test_projection_survives_apply_reanalysis_repair_and_download(client, make_user, fake, asset, service, port):
    files = shut_package()
    # Rename the service identity and port throughout the input, not in production logic.
    for value in files.values():
        if isinstance(value, dict):
            def rename(obj):
                if isinstance(obj, dict):
                    return {rename(k): rename(v) for k, v in obj.items()}
                if isinstance(obj, list):
                    return [rename(v) for v in obj]
                return asset if obj == 'srv-1' else service if obj == 'web' else obj
            updated = rename(value)
            value.clear()
            value.update(updated)
    files['package/network/configs/srv-1.cfg'] = files['package/network/configs/srv-1.cfg'].replace('SRV-1', asset.upper())
    record = files['package/evidence/services.json']['records'][0]
    record.update(state='stopped', listening=False, port=port)
    files['package/requirements.json']['services'][0]['port'] = port
    original = dict(record)
    headers, snapshot, run0, findings = analysed(client, make_user, fake, files)
    finding = next(f for f in findings if f['type'] == 'service_stopped')
    cid = simulated(client, headers, finding['id'], {'type': 'assume_service', 'asset_id': asset, 'service': service})
    applied = client.post(f'/candidates/{cid}/apply', headers=headers)
    assert applied.status_code == 202, applied.text
    v1 = applied.json()['version']
    run1 = applied.json()['run']['id']
    def check_run(run):
        req = next(r for r in client.get(f'/runs/{run}/requirements').json() if r['kind'] == 'service')
        assert req['status'] == 'pass' and req['coverage'] == 'projected'
        assert req['disposition'].startswith('projected:')
        assert any('pending fresh evidence' in n for n in req['notes'])
        assert req['original_record']['state'] == 'stopped'
        assert req['original_record']['source'] == original['source']
        assert req['record']['observed_at'] is None
    check_run(run1)
    rerun = client.post(f"/snapshots/{snapshot['id']}/analyse", headers=headers).json()['id']
    check_run(rerun)
    network_finding = next(f for f in client.get(f'/runs/{rerun}/findings').json() if f['type'] != 'service_stopped')
    c2 = simulated(client, headers, network_finding['id'], no_shut('GigabitEthernet0/2'))
    assert client.get(f'/candidates/{c2}').json()['result_state'] == 'projected'
    applied2 = client.post(f'/candidates/{c2}/apply', headers=headers).json()
    check_run(applied2['run']['id'])
    versions = client.get(f"/snapshots/{snapshot['id']}/versions").json()
    for v in versions:
        z = zipfile.ZipFile(io.BytesIO(client.get(f"/versions/{v['id']}/package").content))
        stored = json.loads(z.read('evidence/services.json'))['records'][0]
        assert {k: stored[k] for k in original} == original
        if v['number']:
            assert stored['projection']['state'] == 'running'
            assert stored['projection']['source'].startswith('ASSUMED')
        else:
            assert 'projection' not in stored
