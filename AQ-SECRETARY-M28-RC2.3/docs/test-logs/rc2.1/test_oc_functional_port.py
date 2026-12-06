"""Additional Windows RC1 acceptance probes using fresh synthetic state."""
import concurrent.futures
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(tempfile.mkdtemp(prefix='oc-func-'))
(ROOT/'runtime').mkdir(); (ROOT/'evidence').mkdir()
SRC = Path(os.environ['AQ_SRC'])
sys.path.insert(0, str(SRC))
from aqsec.app import Secretary
from aqsec.config import load
from aqsec.cli import _backup
from aqsec.server import ensure_operator_token

class Functional(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='rc1-functional-', dir=ROOT/'runtime'))
        self.cfg = load(overrides={'state_dir': str(self.tmp/'state'), 'archive': {'settle_seconds': 0}}, root=SRC)
        self.sec = Secretary(self.cfg)

    def tearDown(self):
        self.sec.shutdown()

    def test_unicode_archive_and_outbox_integrity(self):
        p = self.tmp/'آزمایش فارسی.txt'
        p.write_text('سلام آزمون مصنوعی', encoding='utf-8')
        result = self.sec.archive.ingest(p)
        self.assertEqual(result['status'], 'stored')
        pkg = Path(self.sec.archive.prepare_outbox('AQ-M28-UNICODE', [result['sha256']])['package'])
        self.assertEqual((pkg/p.name).read_bytes(), p.read_bytes())
        self.assertEqual(hashlib.sha256((pkg/p.name).read_bytes()).hexdigest(), result['sha256'])

    def test_deep_windows_archive_path(self):
        p = self.tmp
        while len(str(p)) < 300:
            p = p/'long-directory-segment'
        p.mkdir(parents=True)
        f = p/'AQ-M28-deep.txt'
        f.write_text('synthetic long path', encoding='utf-8')
        self.assertEqual(self.sec.archive.ingest(f)['status'], 'stored')

    def test_inbox_junction_is_not_followed(self):
        target = self.tmp/'outside'
        target.mkdir()
        (target/'do-not-read.txt').write_text('synthetic outside fixture', encoding='utf-8')
        link = self.sec.archive.inbox/'junction'
        p = subprocess.run(['cmd.exe', '/d', '/c', 'mklink', '/J', str(link), str(target)], capture_output=True)
        self.assertEqual(p.returncode, 0)
        try:
            result = self.sec.archive.scan_inbox()
            self.assertEqual(result[0]['status'], 'quarantined')
            self.assertFalse(result[0]['copied'])
            self.assertFalse(list(self.sec.archive.vault.rglob('do-not-read.txt')))
        finally:
            os.rmdir(link)

    def test_permission_error_leaves_no_archive_index(self):
        p = self.tmp/'permission.txt'
        p.write_text('synthetic file', encoding='utf-8')
        with patch('aqsec.archive.hash_file', side_effect=PermissionError('synthetic access denied')):
            with self.assertRaises(PermissionError):
                self.sec.archive.ingest(p)
        self.assertEqual(self.sec.archive.items(), [])

    def test_concurrent_duplicate_mission_creation(self):
        def create(_):
            return self.sec.missions.create('AQ-M28-CONCURRENT', 'same synthetic mission', 'operator')
        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
            result = list(pool.map(create, range(18)))
        self.assertEqual(len(self.sec.missions.list()), 1)
        self.assertEqual(len(self.sec.missions.events_for('AQ-M28-CONCURRENT')), 1)
        self.assertEqual(sum(bool(r.get('idempotent')) for r in result), 17)

    def test_process_crash_restart_and_transfer_recovery(self):
        config = self.tmp/'crash-config.json'
        config.write_text(json.dumps({'state_dir': str(self.tmp/'crash-state')}), encoding='utf-8')
        code = """
import os,sys
from pathlib import Path
from aqsec.app import Secretary
from aqsec.config import load
s=Secretary(load(sys.argv[1]))
s.missions.create('AQ-M28-CRASH','synthetic durable mission','operator')
p=s.state_dir/'proof.txt'; p.write_text('synthetic durable payload')
r=s.archive.ingest(p)
t=s.transfers.request(r['sha256'],'local-fs','synthetic','operator')
with s.store.tx() as db:
    db.execute("UPDATE transfers SET state='in-progress' WHERE id=?",(t['id'],))
os._exit(73)
"""
        proc = subprocess.run([sys.executable, '-B', '-c', code, str(config)], cwd=SRC, capture_output=True)
        self.assertEqual(proc.returncode, 73, proc.stderr.decode(errors='replace'))
        restored = Secretary(load(config, root=SRC))
        try:
            self.assertEqual(restored.recovery_report['previous_shutdown'], 'unclean')
            self.assertEqual(restored.recovery_report['transfers_reset'], 1)
            self.assertEqual(restored.store.integrity(), 'ok')
            self.assertTrue(restored.health()['audit']['ok'])
            self.assertTrue(restored.missions.create('AQ-M28-CRASH', 'synthetic durable mission', 'operator')['idempotent'])
            self.assertEqual(restored.transfers.process()[0]['state'], 'verified')
        finally:
            restored.shutdown()

    def test_sqlite_backup_restore_readback(self):
        self.sec.missions.create('AQ-M28-BACKUP', 'synthetic backup mission', 'operator')
        backup = Path(_backup(self.sec)['backup'])
        digest, rel = (backup/'SHA256SUMS.txt').read_text().strip().split('  ', 1)
        self.assertEqual(hashlib.sha256((backup/rel).read_bytes()).hexdigest(), digest)
        with sqlite3.connect((backup/rel).as_uri()+'?mode=ro', uri=True) as db:
            self.assertEqual(db.execute('PRAGMA integrity_check').fetchone()[0], 'ok')
            self.assertEqual(db.execute('SELECT COUNT(*) FROM missions').fetchone()[0], 1)

    def test_notifications_ack_and_pet_persist_on_restart(self):
        self.sec.pet.acknowledge()
        self.sec.emit('captcha', 'synthetic local intervention', 'AQ-M28-NOTE')
        self.assertEqual(self.sec.pet.current()['state'], 'captcha')
        note = self.sec.notifications.list()[0]
        self.sec.notifications.ack(note['id'])
        self.sec.shutdown()
        restarted = Secretary(self.cfg)
        try:
            self.assertEqual(restarted.pet.current()['state'], 'captcha')
            self.assertEqual(restarted.notifications.list()[0]['acknowledged'], 1)
            self.assertEqual(restarted.recovery_report['previous_shutdown'], 'clean')
        finally:
            restarted.shutdown()

    def test_key_acls_read_only_capture(self):
        ensure_operator_token(self.sec.state_dir)
        paths = [self.sec.state_dir/'operator.token', self.sec.browser.key_path]
        evidence = []
        for p in paths:
            cmd = ['powershell.exe', '-NoProfile', '-NonInteractive', '-Command', '(Get-Acl -LiteralPath $args[0]).Sddl', str(p)]
            # icacls is read-only; contents of the keys are never read into evidence.
            a = subprocess.run(['icacls.exe', str(p)], capture_output=True)
            b = subprocess.run(['icacls.exe', str(p)], capture_output=True)
            self.assertEqual(a.returncode, 0)
            self.assertEqual(a.stdout, b.stdout)
            evidence.append(a.stdout.decode(errors='replace'))
        (ROOT/'evidence/rc1-key-acls.txt').write_text('\n'.join(evidence), encoding='utf-8')

if __name__ == '__main__':
    unittest.main(verbosity=2)
