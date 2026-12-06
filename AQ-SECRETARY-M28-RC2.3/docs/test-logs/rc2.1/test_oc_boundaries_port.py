"""Security/durability requirements. Failures are RC2 escalations, not waived tests.

All paths, databases, queues and payloads in this file are synthetic and isolated.
No owner credential, installed queue or protected production path is accessed.
"""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

SRC = Path(os.environ['AQ_SRC'])
sys.path.insert(0, str(SRC))
RUNTIME = Path(tempfile.mkdtemp(prefix='oc-runtime-'))
from aqsec.app import Secretary
from aqsec.config import load

class RC2Boundaries(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='rc2-', dir=RUNTIME))
        self.sec = self.make()

    def make(self, extra=None):
        return Secretary(load(overrides={'state_dir': str(self.tmp/'state'), 'archive': {'settle_seconds': 0}, **(extra or {})}, root=SRC))

    def tearDown(self):
        self.sec.shutdown()

    def item(self):
        p = self.tmp/'payload.txt'
        p.write_text('synthetic boundary fixture', encoding='utf-8')
        return self.sec.archive.ingest(p)

    def observe(self, name, obj):
        (self.tmp/(name+'.json')).write_text(json.dumps(obj, indent=2, default=str), encoding='utf-8')

    def junction(self, alias, target):
        target.mkdir(parents=True, exist_ok=True)
        if os.name == 'nt':
            p = subprocess.run(['cmd.exe', '/d', '/c', 'mklink', '/J', str(alias), str(target)], capture_output=True)
            self.assertEqual(p.returncode, 0, p.stderr.decode(errors='replace'))
            self.addCleanup(os.rmdir, alias)
        else:  # POSIX analog of a directory junction
            os.symlink(target, alias, target_is_directory=True)

    def test_external_approval_is_consumed(self):
        item = self.item()
        t = self.sec.transfers.request(item['sha256'], 'drive', 'synthetic-destination', 'operator')
        self.sec.approvals.decide(t['approval_id'], True, 'operator')
        self.sec.transfers.process()
        ap = self.sec.approvals.get(t['approval_id'])
        self.observe('approval', ap)
        self.assertEqual(ap['consumed'], 1, 'verified transfer leaves its single-use approval reusable')

    def test_unknown_route_cannot_bypass_approval(self):
        item = self.item()
        try:
            t = self.sec.transfers.request(item['sha256'], 'unexpected-external-route', 'synthetic', 'operator')
        except (ValueError, PermissionError):
            return
        result = self.sec.transfers.process()
        self.observe('unknown-route', dict(transfer=t, result=result))
        self.fail('unknown route accepted with no approval and processed by uploader')

    def test_unknown_principal_cannot_request_transfer(self):
        item = self.item()
        try:
            t = self.sec.transfers.request(item['sha256'], 'local-fs', 'synthetic', 'unknown-agent')
        except (ValueError, PermissionError):
            return
        self.observe('unknown-principal', t)
        self.fail('transfer.request does not enforce per-agent permission')

    def test_outside_inbox_ancestor_junction_is_rejected(self):
        target = self.tmp/'synthetic-target'
        alias = self.tmp/'alias'
        self.junction(alias, target)
        (target/'proof.txt').write_text('synthetic target must not be read through alias', encoding='utf-8')
        result = self.sec.archive.ingest(alias/'proof.txt')
        self.observe('ancestor-junction', result)
        self.assertEqual(result['status'], 'quarantined')
        self.assertFalse(result.get('copied', False))

    def test_archive_destination_junction_refused(self):
        target = self.tmp/'synthetic-protected-target'
        alias = self.tmp/'vault-alias'
        self.junction(alias, target)
        other = None
        try:
            other = self.make({'archive': {'store': str(alias)}})
        except (ValueError, RuntimeError):
            return
        finally:
            if other:
                other.shutdown()
        self.fail('archive destination reparse point accepted at startup')

    def test_unlisted_run_json_cannot_produce_verified_pass(self):
        run = self.tmp/'untrusted-seal'
        run.mkdir()
        data = b'synthetic report payload'
        (run/'report.txt').write_bytes(data)
        raw = (hashlib.sha256(data).hexdigest()+'  report.txt\n').encode()
        (run/'SHA256SUMS.txt').write_bytes(raw)
        (run/'SEAL.json').write_text(json.dumps({'schema': 'aq-qa-seal/1', 'manifest_sha256': hashlib.sha256(raw).hexdigest(), 'files': 1, 'run_id': 'unlisted-result', 'mission_id': 'AQ-M28-SYNTHETIC'}), encoding='utf-8')
        (run/'run.json').write_text(json.dumps({'status': 'PASSED', 'exit_code': 0, 'agent': {'claims_trusted': False}}), encoding='utf-8')
        result = self.sec.qa.import_run(run, 'operator')
        self.observe('unlisted-result', result)
        self.assertNotEqual(result['verdict'], 'PASS-VERIFIED')

    def test_connected_memory_failure_is_durably_queued(self):
        memory = self.sec.memory
        class BrokenMemory:
            def get_mission(self, mission_id):
                return {'status': 'PENDING', 'title': 'synthetic mirror'}
            def update_mission(self, **kwargs):
                raise OSError('synthetic unavailable database')
        memory.mod = BrokenMemory()
        self.sec.missions.create('AQ-M28-DURABLE', 'synthetic mirror', 'operator')
        pending = self.sec.store.one("SELECT COUNT(*) AS n FROM memory_outbox WHERE state='pending'")['n']
        self.observe('outbox', {'pending': pending, 'mission_committed': bool(self.sec.missions.get('AQ-M28-DURABLE'))})
        self.assertGreater(pending, 0, 'connected component failure loses durable mirror operation')

    def test_zip_crc_failure_cannot_be_stored(self):
        import io
        import zipfile
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, 'w', compression=zipfile.ZIP_STORED) as z:
            z.writestr('report.txt', b'crc-synthetic-unique')
        raw = bytearray(buf.getvalue())
        offset = raw.index(b'crc-synthetic-unique')
        raw[offset] ^= 1
        p = self.tmp/'bad-crc.zip'
        p.write_bytes(raw)
        result = self.sec.archive.ingest(p)
        self.observe('crc', result)
        self.assertEqual(result['status'], 'quarantined', 'central directory parses but corrupt member payload was accepted')

if __name__ == '__main__':
    unittest.main(verbosity=2)
