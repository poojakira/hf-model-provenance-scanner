import json

from scanner.av_assurance import COMPONENTS, SCENARIOS, digest_bytes, release_digest
from scanner.av_report_integrity import assess_bound_reports


def fixture():
    manifest = {k: digest_bytes(k.encode()) for k in COMPONENTS}
    rows, raw = [], {}
    for name in sorted(SCENARIOS):
        row = {'scenario': name, 'release_digest': release_digest(manifest), 'result': 'PASS'}
        body = json.dumps(row).encode()
        digest = digest_bytes(body)
        raw[digest] = body
        rows.append(dict(row, report_digest=digest))
    return manifest, rows, raw


def test_valid_bytes_do_not_authenticate_origin():
    m, rows, raw = fixture()
    result = assess_bound_reports(m, m, rows, raw)
    assert result['state'] == 'STRUCTURALLY_COMPLETE_UNVERIFIED'
    assert not result['origin_authenticated'] and not result['deployment_authorized']


def test_missing_and_tampered_bytes():
    m, rows, raw = fixture()
    raw.pop(rows[0]['report_digest'])
    raw[rows[1]['report_digest']] += b' '
    result = assess_bound_reports(m, m, rows, raw)
    assert result['state'] == 'HOLD'
    assert len(result['report_integrity_errors']) == 2


def test_digest_valid_but_identity_mismatch():
    m, rows, raw = fixture()
    body = b'{"scenario":"different"}'
    digest = digest_bytes(body)
    rows[0]['report_digest'] = digest
    raw[digest] = body
    assert assess_bound_reports(m, m, rows, raw)['state'] == 'HOLD'


def test_duplicate_keys_rejected():
    m, rows, raw = fixture()
    body = b'{"scenario":"a","scenario":"b"}'
    digest = digest_bytes(body)
    rows[0]['report_digest'] = digest
    raw[digest] = body
    assert assess_bound_reports(m, m, rows, raw)['state'] == 'HOLD'
