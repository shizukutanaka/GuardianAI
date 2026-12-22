#!/usr/bin/env python3
"""GuardianAI Automation Tests - generates and runs real, executable tests.

Each generated file calls test() under __main__, so a PASS means the
assertions actually ran. sys.path is fixed inside every generated file,
so tests pass regardless of the caller's working directory.
"""
import json
import subprocess
import sys
from datetime import datetime
from pathlib import Path

SRC_DIR = Path(__file__).resolve().parent          # src/
ROOT_DIR = SRC_DIR.parent                          # repo root
TEST_DIR = SRC_DIR / "test_files"
REPORT_DIR = SRC_DIR / "test_reports"

CONFIG = {
    "retry_count": 3,
    "timeout": 300,
}

HEADER = (
    "import os, sys\n"
    "sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))\n"
)

FOOTER = '\n\nif __name__ == "__main__":\n    test()\n    print("PASS")\n'

TESTS = {
    "classify": HEADER + """
def test():
    from guardian_ai.router import Router
    r = Router()
    assert r.analyze('決算書のリスク評価')['agent'] == 'accounting'
    assert r.analyze('サーバー障害分析')['agent'] == 'it'
    assert r.analyze('コードレビュー')['agent'] == 'developer'
""" + FOOTER,

    "router_config_shape": HEADER + """
def test():
    import tempfile
    from pathlib import Path
    from guardian_ai.router import RouterConfig

    expected_defaults = {'simple': 'llama3:8b',
                         'medium': 'llama3:8b',
                         'complex': 'llama3:70b'}
    broken_payloads = (
        '[]',
        '\"x\"',
        '{\"model_selector\": []}',
        '{\"model_selector\": {\"complexity\": \"abc\"}}',
        '{\"model_selector\": {\"complexity\": {\"simple\": 123, '
        '\"medium\": null, \"complex\": {\"x\": 1}}}}',
    )
    with tempfile.TemporaryDirectory() as td:
        path = Path(td) / 'model_selector.json'
        for payload in broken_payloads:
            path.write_text(payload, encoding='utf-8')
            cfg = RouterConfig(path)
            assert cfg.default_model == 'llama3:8b'
            assert cfg.complexity_map == expected_defaults

        path.write_text('{\"model_selector\": {\"default\": \"custom-model\", '
                        '\"complexity\": {\"simple\": \"small-model\", '
                        '\"complex\": \"big-model\"}}}', encoding='utf-8')
        cfg = RouterConfig(path)
        assert cfg.default_model == 'custom-model'
        assert cfg.complexity_map == {'simple': 'small-model',
                                      'medium': 'llama3:8b',
                                      'complex': 'big-model'}
""" + FOOTER,

    "license_shape": HEADER + """
def test():
    import base64, json, tempfile
    from pathlib import Path
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives import serialization
    from guardian_ai import licensing

    with tempfile.TemporaryDirectory() as td:
        path = Path(td) / 'broken.license'
        for payload in ('[]', '"x"', '123', 'null'):
            path.write_text(payload, encoding='utf-8')
            result = licensing.verify_license(path)
            assert result['valid'] is False
            assert isinstance(result['reason'], str) and result['reason']

        directory = Path(td) / 'directory.license'
        directory.mkdir()
        result = licensing.verify_license(directory)
        assert result['valid'] is False
        assert 'not a regular file' in result['reason']
        if hasattr(os, 'mkfifo'):
            fifo = Path(td) / 'fifo.license'
            os.mkfifo(fifo)
            result = licensing.verify_license(fifo)
            assert result['valid'] is False
            assert 'not a regular file' in result['reason']
        oversized = Path(td) / 'oversized.license'
        oversized.write_bytes(b' ' * (1024 * 1024 + 1))
        result = licensing.verify_license(oversized)
        assert result['valid'] is False
        assert 'too large' in result['reason']

        priv = Ed25519PrivateKey.generate()
        old = licensing.PUBLIC_KEY_B64
        licensing.PUBLIC_KEY_B64 = base64.b64encode(
            priv.public_key().public_bytes(
                serialization.Encoding.Raw,
                serialization.PublicFormat.Raw)).decode()
        try:
            def write_signed(body, name='signed.license'):
                signed_path = Path(td) / name
                signed_path.write_text(json.dumps({
                    'license': body,
                    'signature': base64.b64encode(
                        priv.sign(licensing._canonical(body))).decode(),
                }), encoding='utf-8')
                return signed_path

            body = {'product': 'GuardianAI', 'licensee': 'shape-test',
                    'seats': 1, 'issued': '2026-01-01T00:00:00+00:00',
                    'expires': 20200101, 'features': []}
            path.write_text(json.dumps({
                'license': body,
                'signature': base64.b64encode(
                    priv.sign(licensing._canonical(body))).decode(),
            }), encoding='utf-8')
            result = licensing.verify_license(path)
            assert result['valid'] is False
            assert 'expires' in result['reason']

            # A signed payload with malformed entitlement metadata is not a
            # valid license: downstream doctor/status rendering must not have
            # to guess what 'licensed to None' or 'None seat(s)' means.
            good = {'product': 'GuardianAI', 'licensee': 'shape-test',
                    'seats': 1, 'issued': '2026-01-01T00:00:00+00:00',
                    'expires': None, 'features': []}
            assert licensing.verify_license(write_signed(good))['valid'] is True
            for field, bad_value in (('licensee', None), ('licensee', 123),
                                     ('seats', None), ('seats', '1'),
                                     ('seats', 0), ('seats', -1),
                                     ('issued', None), ('issued', 123),
                                     ('issued', {}), ('issued', 'not-a-date'),
                                     ('expires', False), ('expires', 0),
                                     ('expires', ''), ('expires', []),
                                     ('features', 'admin'),
                                     ('features', {'admin': True}),
                                     ('features', 42),
                                     ('features', [1, 2]),
                                     ('features', None)):
                malformed = dict(good)
                malformed[field] = bad_value
                result = licensing.verify_license(
                    write_signed(malformed, 'malformed.license'))
                assert result['valid'] is False
                assert field in result['reason']
            missing_issued = dict(good)
            del missing_issued['issued']
            result = licensing.verify_license(
                write_signed(missing_issued, 'missing-issued.license'))
            assert result['valid'] is False
            assert 'issued' in result['reason']

            # A broken local crypto backend is an environment failure, not
            # evidence that the customer forged or tampered the file.
            good_path = write_signed(good, 'good.license')
            import builtins
            real_import = builtins.__import__
            def blocked_import(name, *args, **kwargs):
                if name.startswith('cryptography'):
                    raise ImportError('simulated broken cryptography')
                return real_import(name, *args, **kwargs)
            builtins.__import__ = blocked_import
            try:
                result = licensing.verify_license(good_path)
            finally:
                builtins.__import__ = real_import
            assert result['valid'] is False
            assert 'verification unavailable' in result['reason']
            assert 'forged or tampered' not in result['reason']

            # A corrupted embedded vendor key is a build defect, likewise not
            # evidence about the license file itself.
            signed_key = licensing.PUBLIC_KEY_B64
            licensing.PUBLIC_KEY_B64 = base64.b64encode(b'short').decode()
            try:
                result = licensing.verify_license(good_path)
            finally:
                licensing.PUBLIC_KEY_B64 = signed_key
            assert result['valid'] is False
            assert 'vendor public key' in result['reason']
            assert 'forged or tampered' not in result['reason']

            # A dangling guardianai.license directory entry is a broken
            # license, not an absent one: it must not fall through to a valid
            # legacy shieldai.license and silently become licensed.
            saved_data_dir = os.environ.get('GUARDIANAI_DATA_DIR')
            os.environ['GUARDIANAI_DATA_DIR'] = td
            try:
                legacy_body = {'product': 'ShieldAI', 'licensee': 'legacy',
                               'seats': 1,
                               'issued': '2026-01-01T00:00:00+00:00',
                               'expires': None, 'features': []}
                legacy = Path(td) / licensing._LEGACY_LICENSE_FILE
                legacy.write_text(json.dumps({
                    'license': legacy_body,
                    'signature': base64.b64encode(
                        priv.sign(licensing._canonical(legacy_body))).decode(),
                }), encoding='utf-8')
                default = Path(td) / licensing.LICENSE_FILE
                if os.name == 'nt':
                    # Symlink creation is privilege-dependent on Windows. The
                    # contract being tested is metadata-present/open-missing,
                    # so reproduce exactly that metadata state instead.
                    real_lstat = os.lstat
                    def dangling_lstat(target, *args, **kwargs):
                        if Path(target) == default:
                            return real_lstat(td)
                        return real_lstat(target, *args, **kwargs)
                    os.lstat = dangling_lstat
                    try:
                        result = licensing.license_status()
                    finally:
                        os.lstat = real_lstat
                else:
                    os.symlink(str(Path(td) / 'missing-target'), str(default))
                    result = licensing.license_status()
                assert result['valid'] is False
                assert 'cannot read license' in result['reason']
            finally:
                if saved_data_dir is None:
                    os.environ.pop('GUARDIANAI_DATA_DIR', None)
                else:
                    os.environ['GUARDIANAI_DATA_DIR'] = saved_data_dir

            # If the data directory itself cannot be resolved, license_status
            # is still a reportable invalid state, not a raw exception that
            # takes down the CLI license command.
            blocker = Path(td) / 'blocker'
            blocker.write_text('x', encoding='utf-8')
            os.environ['GUARDIANAI_DATA_DIR'] = str(blocker / 'child')
            try:
                result = licensing.license_status()
            finally:
                if saved_data_dir is None:
                    os.environ.pop('GUARDIANAI_DATA_DIR', None)
                else:
                    os.environ['GUARDIANAI_DATA_DIR'] = saved_data_dir
            assert result['valid'] is False
            assert 'cannot resolve license location' in result['reason']

            # doctor is the diagnostic surface: a corrupt license must not
            # collapse into the same bare 'community' detail as a machine
            # that honestly has no license file.
            import subprocess
            doctor_data = Path(td) / 'doctor-data'
            doctor_data.mkdir()
            (doctor_data / licensing.LICENSE_FILE).write_text(
                '{not json', encoding='utf-8')
            env = os.environ.copy()
            env['GUARDIANAI_DATA_DIR'] = str(doctor_data)
            root = Path(__file__).resolve().parents[2]
            cp = subprocess.run(
                [sys.executable, str(root / 'src' / 'main.py'),
                 '--lang', 'en', 'doctor'],
                cwd=root, env=env, capture_output=True, text=True,
                timeout=30)
            assert cp.returncode == 0, cp.stderr
            assert 'cannot read license' in cp.stdout, cp.stdout
        finally:
            licensing.PUBLIC_KEY_B64 = old
""" + FOOTER,

    "agents": HEADER + """
def test():
    from guardian_ai.router import Router
    r = Router()
    result = r.analyze('契約書の法律リスク')
    for key in ('agent', 'model', 'complexity', 'tasks', 'thinking'):
        assert key in result, key
    assert result['agent'] == 'legal'
    assert len(result['tasks']) > 0
""" + FOOTER,

    "think": HEADER + """
def test():
    from guardian_ai.first_principles import FirstPrinciples
    fp = FirstPrinciples()
    out = fp.think('契約書の法律リスク', agent='legal')
    assert out['agent'] == 'legal'
    assert len(out['fundamentals']) > 0
    assert len(out['plan']) >= 4
    # Japanese keyword triggers must fire
    out2 = fp.think('サーバー障害分析')
    assert any('Reproduction' in u for u in out2['unknowns'])
    out3 = fp.think('契約書レビュー')
    assert any('valid version' in q['principle'] for q in out3['questioned'])
    # general agent: fundamentals must not be duplicated
    out4 = fp.think('一般事務処理')
    assert len(out4['fundamentals']) == len(set(out4['fundamentals']))
""" + FOOTER,

    "encrypt": HEADER + """
def test():
    from guardian_ai.encryption import Encryption
    e = Encryption()
    ct = e.encrypt('test')
    assert e.decrypt(ct) == 'test'
    # Key persistence: a fresh instance must decrypt old ciphertext
    e2 = Encryption()
    assert e2.decrypt(ct) == 'test'
""" + FOOTER,

    "tamper": HEADER + """
def test():
    from guardian_ai.encryption import Encryption
    e = Encryption()
    ct = e.encrypt('integrity check')
    raw = bytearray(__import__('base64').b64decode(ct))
    raw[-1] ^= 0xFF  # flip a tag bit
    import base64
    bad = base64.b64encode(bytes(raw)).decode()
    try:
        e.decrypt(bad)
    except ValueError:
        return
    raise AssertionError('tampered ciphertext was accepted')
""" + FOOTER,

    "search": HEADER + """
def test():
    import os
    from guardian_ai.local_search import LocalSearch
    src = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')
    s = LocalSearch(src)
    py_files = s.search_files('*.py')
    assert len(py_files) > 0
    assert all(f.endswith('.py') for f in py_files)
    # excluded dirs must not be walked
    assert not any('venv' in f.split(os.sep) for f in py_files)
""" + FOOTER,

    "execute": HEADER + """
def test():
    from guardian_ai.router import Router
    from guardian_ai.executor import Executor
    from guardian_ai.ollama_inference import OllamaClient
    router = Router()
    # dead port -> deterministic path, no LLM dependency in tests
    ex = Executor(llm=OllamaClient(host='http://127.0.0.1:9', timeout=1))

    # legal: contract-like text inline in the request
    req = "契約書の法律リスク: 甲は本件業務を遂行すること。乙は秘密を保持すること。第2版 2026年1月改訂"
    out = ex.execute(req, router.analyze(req))
    assert out['status'] == 'done', out.get('reason')
    assert any(e['kind'] == 'obligation' for e in out['evidence'])
    assert any(v['status'] == 'evidence_found' for v in out['verification'])
    assert 'ローカル解析結果' in out['answer']

    # it: pasted log line
    req2 = "サーバー障害分析 ERROR 2026-11-07T01:23:45 connection timeout host 10.0.0.1"
    out2 = ex.execute(req2, router.analyze(req2))
    assert out2['status'] == 'done'
    assert any(e['kind'] in ('error', 'timestamp', 'host') for e in out2['evidence'])

    # medical: PHI-shaped content must block before extraction
    req3 = "カルテ確認 -----BEGIN RSA PRIVATE KEY----- test"
    out3 = ex.execute(req3, router.analyze(req3))
    assert out3['status'] == 'blocked'

    # ingestion: bare filename resolved under search_root via LocalSearch
    import os, tempfile
    with tempfile.TemporaryDirectory() as td:
        fp = os.path.join(td, 'server_log.txt')
        with open(fp, 'w', encoding='utf-8') as f:
            f.write('ERROR 2026-11-07T01:00:00 disk full on db01')
        req4 = "サーバー障害分析 server_log.txt"
        out4 = Executor(llm=OllamaClient(host='http://127.0.0.1:9', timeout=1),
                        search_root=td).execute(req4, router.analyze(req4))
        assert out4['status'] == 'done'
        assert len(out4['files']) == 1
        assert any(e['kind'] == 'error' for e in out4['evidence'])

        # The size cap is necessary, but dropping an existing referenced
        # file without saying so makes 'no file reference' a false claim.
        big = os.path.join(td, 'big.log')
        with open(big, 'w', encoding='utf-8') as f:
            f.write('x' * (64 * 1024 + 1))
        out5 = Executor(llm=OllamaClient(host='http://127.0.0.1:9', timeout=1),
                        search_root=td).execute('inspect big.log',
                                                router.analyze('inspect big.log'))
        assert out5['files'] == []
        ingestion = out5['steps'][0]
        assert ingestion['status'] == 'partial', ingestion
        assert 'exceeds the 65536-byte cap' in ingestion['detail'], ingestion
        assert 'big.log' in ingestion['detail'], ingestion
        assert 'ファイル参照なし' not in out5['answer'], out5['answer']
        assert 'big.log' in out5['answer'], out5['answer']
""" + FOOTER,

    "ollama": HEADER + """
def test():
    import time
    from guardian_ai.ollama_inference import OllamaClient
    c = OllamaClient(timeout=1.0)
    t0 = time.time()
    avail = c.available()
    assert time.time() - t0 < 5, 'available() must fail fast'
    if avail:
        names = c.models()
        assert isinstance(names, list) and names, 'daemon up but no models'
        assert c.pick_model('llama3.2:1b') is not None, 'live pick_model failed'
    else:
        assert c.models() == []
        assert c.pick_model('llama3:8b') is None
        # executor must still answer deterministically without a daemon
        from guardian_ai.router import Router
        from guardian_ai.executor import Executor
        out = Executor(llm=c).execute('一般事務処理', Router().analyze('一般事務処理'))
        assert out['status'] == 'done' and out['llm_model'] is None
""" + FOOTER,

    "ollama_response_shape": HEADER + """
def test():
    import urllib.request
    from guardian_ai.ollama_inference import OllamaClient

    class FakeResponse:
        def read(self):
            return b'["x"]'
        def __enter__(self):
            return self
        def __exit__(self, *args):
            return False

    c = OllamaClient(timeout=1.0)
    real_urlopen = urllib.request.urlopen
    try:
        urllib.request.urlopen = lambda req, timeout=0: FakeResponse()
        assert c._get('/api/tags', 1.0) is None
        assert c._post('/api/generate', {}, 1.0) is None
        assert c.generate('prompt', 'model') is None
        assert c.chat([{'role': 'user', 'content': 'x'}], 'model') is None
    finally:
        urllib.request.urlopen = real_urlopen

    c._post = lambda path, payload, timeout: ['x']
    assert c.generate('prompt', 'model') is None
    assert c.chat([{'role': 'user', 'content': 'x'}], 'model') is None

    c._get = lambda path, timeout: ['x']
    assert c.models() == []
    assert c.loaded() == []

    c._get = lambda path, timeout: {'models': 'abc'}
    assert c.models() == []
    assert c.loaded() == []

    def mixed_get(path, timeout):
        if path == '/api/tags':
            return {'models': ['bad', None, {'name': ''}, {'name': 123},
                               {'name': 'good:1'}, {'name': 'other:2'}]}
        if path == '/api/ps':
            return {'models': ['bad', None, {'name': ''}, {'name': 123},
                               {'name': 'loaded:1'}]}
        return None

    c._get = mixed_get
    assert c.models() == ['good:1', 'other:2']
    assert c.loaded() == ['loaded:1']
    assert c.pick_model() == 'loaded:1'
    assert c.pick_model('good:1') == 'good:1'
""" + FOOTER,

    "ollama_malformed_body": HEADER + """
def test():
    import urllib.request
    from guardian_ai.ollama_inference import OllamaClient

    class GarbageResponse:
        def read(self):
            return b'\\xff\\xfe\\x00not-utf8'
        def __enter__(self):
            return self
        def __exit__(self, *args):
            return False

    # A body that is not UTF-8 at all (sick daemon, or a different
    # service answering on the port) must read as 'unavailable',
    # never raise out of the client: available() failing open with an
    # exception would take down status/doctor and the whole request.
    c = OllamaClient(timeout=1.0)
    real_urlopen = urllib.request.urlopen
    try:
        urllib.request.urlopen = lambda req, timeout=0: GarbageResponse()
        assert c._get('/api/tags', 1.0) is None
        assert c._post('/api/generate', {}, 1.0) is None
        assert c.available() is False
        assert c.generate('prompt', 'model') is None
        assert c.chat([{'role': 'user', 'content': 'x'}], 'model') is None
    finally:
        urllib.request.urlopen = real_urlopen

    # The response/content fields are declared text: a non-string
    # value is a malformed answer and must become None, not flow into
    # callers that treat the result as text (Executor calls .strip()).
    c2 = OllamaClient(timeout=1.0)
    c2._post = lambda path, payload, timeout: {'response': 12345}
    assert c2.generate('prompt', 'model') is None
    c2._post = lambda path, payload, timeout: {'response': {'x': 1}}
    assert c2.generate('prompt', 'model') is None
    c2._post = lambda path, payload, timeout: {'response': 'ok'}
    assert c2.generate('prompt', 'model') == 'ok'
    c2._post = lambda path, payload, timeout: {
        'message': {'content': ['a', 'b']}}
    assert c2.chat([{'role': 'user', 'content': 'x'}], 'model') is None
    c2._post = lambda path, payload, timeout: {
        'message': {'content': 'ok'}}
    assert c2.chat([{'role': 'user', 'content': 'x'}], 'model') == 'ok'

    # End to end: a daemon answering with a non-string response must
    # degrade the Executor to the deterministic answer, not kill it.
    from guardian_ai.router import Router
    from guardian_ai.executor import Executor
    c3 = OllamaClient(timeout=1.0)
    c3._get = lambda path, timeout: {'models': [{'name': 'm1'}]}
    c3._post = lambda path, payload, timeout: {'response': 12345}
    out = Executor(llm=c3).execute(
        'hello world test', Router().analyze('hello world test'))
    assert out['status'] == 'done', out.get('reason')
    assert out['llm_model'] is None
""" + FOOTER,

    "chain": HEADER + """
def test():
    import os, tempfile
    from guardian_ai.db import init_database, audit_log, verify_audit_chain
    with tempfile.TemporaryDirectory() as td:
        conn = init_database(os.path.join(td, 't.db'))
        for i in range(3):
            audit_log(conn, 'general', f'req{i}', f'res{i}')
        assert verify_audit_chain(conn)['ok'] is True
        # append-only trigger blocks naive edits at the DB layer
        try:
            conn.execute("UPDATE audit_logs SET result='hacked' WHERE id=2")
            assert False, 'UPDATE must be blocked by append-only trigger'
        except Exception:
            conn.rollback()
        # attacker bypasses the trigger layer - the HMAC chain must catch it
        conn.execute("DROP TRIGGER IF EXISTS audit_no_update")
        conn.execute("UPDATE audit_logs SET result='hacked' WHERE id=2")
        conn.commit()
        v = verify_audit_chain(conn)
        assert v['ok'] is False and v['broken_at'] == 2
        # deleting the newest rows must also be caught by chain_state
        conn.execute("DROP TRIGGER IF EXISTS audit_no_delete")
        conn.execute("DELETE FROM audit_logs WHERE id=3")
        conn.commit()
        assert verify_audit_chain(conn)['ok'] is False
        conn.close()
""" + FOOTER,  # nosec B608 - template has literal SQL for trigger tests, no interpolation

    "chain_migration_crash_atomic": HEADER + """
def test():
    import base64, hashlib, os, sqlite3, subprocess, sys, tempfile, time
    from guardian_ai.db import init_database, audit_log, verify_audit_chain

    key = base64.b64encode(b'M' * 32).decode()
    saved_key = os.environ.get('GUARDIANAI_KEY_AUDIT_CHAIN')
    saved_data_dir = os.environ.get('GUARDIANAI_DATA_DIR')
    os.environ['GUARDIANAI_KEY_AUDIT_CHAIN'] = key
    child = '''
import os, sys, time
sys.path.insert(0, os.environ["SRC"])
import guardian_ai.db as db
orig = db._bootstrap_chain_state
def pause(conn, **kwargs):
    f = open(os.environ["READY"], "w", encoding="utf-8")
    f.write("ready")
    f.close()
    time.sleep(30)
    return orig(conn, **kwargs)
db._bootstrap_chain_state = pause
conn = db.init_database(sys.argv[1])
conn.close()
'''
    def legacy_hash(prev, agent, req, res, ts):
        body = f'{prev}|{agent}|{req}|{res}|{ts}'
        return hashlib.sha256(body.encode('utf-8')).hexdigest()

    try:
        with tempfile.TemporaryDirectory() as td:
            os.environ['GUARDIANAI_DATA_DIR'] = td
            path = os.path.join(td, 'legacy.db')
            conn = sqlite3.connect(path)
            conn.execute("CREATE TABLE agents (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT UNIQUE NOT NULL, model TEXT NOT NULL, complexity TEXT DEFAULT 'medium', created_at TEXT DEFAULT CURRENT_TIMESTAMP)")
            conn.execute('CREATE TABLE audit_logs (id INTEGER PRIMARY KEY AUTOINCREMENT, agent TEXT NOT NULL, request TEXT NOT NULL, result TEXT NOT NULL, timestamp TEXT DEFAULT CURRENT_TIMESTAMP, latency_ms INTEGER, chain_hash TEXT, FOREIGN KEY (agent) REFERENCES agents (name))')
            conn.execute("INSERT INTO agents (name, model) VALUES ('general', 'llama3:8b')")
            prev = ''
            hashes = []
            for i in range(3):
                ts = f'2026-01-01 00:00:0{i}'
                h = legacy_hash(prev, 'general', f'req{i}', f'res{i}', ts)
                conn.execute('INSERT INTO audit_logs (agent, request, result, timestamp, chain_hash) VALUES (?, ?, ?, ?, ?)',
                             ('general', f'req{i}', f'res{i}', ts, h))
                hashes.append(h)
                prev = h
            conn.commit()
            conn.close()

            ready = os.path.join(td, 'ready')
            src = os.path.abspath(os.path.join(
                os.path.dirname(os.path.abspath(__file__)), '..'))
            env = os.environ.copy()
            env['SRC'] = src
            env['READY'] = ready
            env['PYTHONPATH'] = src
            proc = subprocess.Popen(
                [sys.executable, '-c', child, path],
                stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, env=env)
            for _ in range(1000):
                if os.path.exists(ready) or proc.poll() is not None:
                    break
                time.sleep(0.005)
            if proc.poll() is None:
                proc.kill()
            _, err = proc.communicate(timeout=10)
            assert os.path.exists(ready), err.decode('utf-8', 'replace')

            raw = sqlite3.connect(path)
            try:
                tables = {r[0] for r in raw.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'")}
                stored = [r[0] for r in raw.execute(
                    'SELECT chain_hash FROM audit_logs ORDER BY id')]
            finally:
                raw.close()
            assert 'chain_state' not in tables
            assert stored == hashes

            conn = init_database(path)
            try:
                result = verify_audit_chain(conn)
                assert result['ok'] is True and result['entries'] == 3, result
                audit_log(conn, 'general', 'post-crash append', 'result')
                result = verify_audit_chain(conn)
                assert result['ok'] is True and result['entries'] == 4, result
            finally:
                conn.close()
    finally:
        if saved_key is None:
            os.environ.pop('GUARDIANAI_KEY_AUDIT_CHAIN', None)
        else:
            os.environ['GUARDIANAI_KEY_AUDIT_CHAIN'] = saved_key
        if saved_data_dir is None:
            os.environ.pop('GUARDIANAI_DATA_DIR', None)
        else:
            os.environ['GUARDIANAI_DATA_DIR'] = saved_data_dir
""" + FOOTER,

    "chain_concurrent_append": HEADER + """
def test():
    import base64, os, sqlite3, subprocess, sys, tempfile, time
    from pathlib import Path
    from guardian_ai.db import init_database, verify_audit_chain

    key = base64.b64encode(b'K' * 32).decode()
    saved_key = os.environ.get('GUARDIANAI_KEY_AUDIT_CHAIN')
    saved_data_dir = os.environ.get('GUARDIANAI_DATA_DIR')
    os.environ['GUARDIANAI_KEY_AUDIT_CHAIN'] = key
    child = '''
import os, sqlite3, sys, time
sys.path.insert(0, os.environ["SRC"])
import guardian_ai.db as db
path, ready = sys.argv[1], sys.argv[2]
conn = sqlite3.connect(path)
real_chain_hash = db._chain_hash
first = [True]
def slow_chain_hash(prev, *args, **kwargs):
    h = real_chain_hash(prev, *args, **kwargs)
    if first[0]:
        first[0] = False
        time.sleep(0.2)
    return h
db._chain_hash = slow_chain_hash
while not os.path.exists(ready):
    time.sleep(0.0005)
for i in range(3):
    db.audit_log(conn, "general",
                 os.environ["TOKEN"] + "-req-" + str(i), "res")
conn.close()
'''
    try:
        with tempfile.TemporaryDirectory() as td:
            os.environ['GUARDIANAI_DATA_DIR'] = td
            path = os.path.join(td, 'race.db')
            init_database(path).close()
            ready = os.path.join(td, 'ready')
            src = os.path.abspath(os.path.join(
                os.path.dirname(os.path.abspath(__file__)), '..'))
            env = os.environ.copy()
            env['SRC'] = src
            env['PYTHONPATH'] = src
            procs = []
            for n in range(3):
                child_env = env.copy()
                child_env['TOKEN'] = f'worker{n}'
                procs.append(subprocess.Popen(
                    [sys.executable, '-c', child, path, ready],
                    stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                    env=child_env))
            time.sleep(0.15)
            Path(ready).write_text('go', encoding='utf-8')
            errors = []
            for proc in procs:
                _, err = proc.communicate(timeout=20)
                if proc.returncode:
                    errors.append(err.decode('utf-8', 'replace')[-500:])
            assert not errors, errors
            conn = sqlite3.connect(path)
            try:
                rows = conn.execute(
                    'SELECT COUNT(*) FROM audit_logs').fetchone()[0]
                state = conn.execute(
                    'SELECT row_count FROM chain_state WHERE id=1').fetchone()[0]
                result = verify_audit_chain(conn)
            finally:
                conn.close()
            assert rows == 9
            assert state == 9
            assert result['ok'] is True, result
    finally:
        if saved_key is None:
            os.environ.pop('GUARDIANAI_KEY_AUDIT_CHAIN', None)
        else:
            os.environ['GUARDIANAI_KEY_AUDIT_CHAIN'] = saved_key
        if saved_data_dir is None:
            os.environ.pop('GUARDIANAI_DATA_DIR', None)
        else:
            os.environ['GUARDIANAI_DATA_DIR'] = saved_data_dir
""" + FOOTER,

    "export": HEADER + """
def test():
    import os, tempfile
    from guardian_ai.db import init_database, audit_log, export_audit
    from guardian_ai.encryption import Encryption
    with tempfile.TemporaryDirectory() as td:
        conn = init_database(os.path.join(td, 't.db'))
        audit_log(conn, 'general', 'secret request 42', 'some result')
        path = export_audit(conn, out_dir=td)
        raw = open(path, encoding='utf-8').read()
        assert 'secret request 42' not in raw   # ciphertext on disk
        dec = Encryption().decrypt(raw)
        assert 'secret request 42' in dec       # decrypts back

        # limit feeds SQL LIMIT unvalidated: negative means "unlimited"
        # in SQLite and strings coerce - both misreport `truncated`.
        for bad in (-1, -(2**64), '1', 1.5, True):
            try:
                export_audit(conn, limit=bad, out_dir=td)
            except ValueError:
                pass
            else:
                raise AssertionError(f'limit {bad!r} accepted')

        import json
        for huge in (2**63 - 1, 2**63, 2**64):
            huge_path = export_audit(conn, limit=huge, out_dir=td)
            huge_payload = json.loads(Encryption().decrypt(
                open(huge_path, encoding='utf-8').read()))
            assert len(huge_payload['entries']) == 1, huge
            assert huge_payload['truncated'] is False, huge
        audit_log(conn, 'general', 'second request', 'second result')
        capped_path = export_audit(conn, limit=1, out_dir=td)
        capped_payload = json.loads(Encryption().decrypt(
            open(capped_path, encoding='utf-8').read()))
        assert len(capped_payload['entries']) == 1
        assert capped_payload['truncated'] is True
        conn.close()
""" + FOOTER,

    "export_perm": HEADER + """
def test():
    import os, tempfile
    from guardian_ai.db import init_database, audit_log, export_audit
    if os.name == 'nt':
        return
    with tempfile.TemporaryDirectory() as td:
        conn = init_database(os.path.join(td, 't.db'))
        audit_log(conn, 'general', 'export permission check', 'result')
        path = export_audit(conn, out_dir=td)
        assert os.path.exists(path)
        mode = os.stat(path).st_mode & 0o777
        assert mode == 0o600, oct(mode)
        conn.close()
""" + FOOTER,

    "export_dir": HEADER + """
import stat
def test():
    import os, tempfile
    if os.name == 'nt':
        return
    from guardian_ai.db import init_database, audit_log, export_audit
    with tempfile.TemporaryDirectory() as td:
        conn = init_database(os.path.join(td, 't.db'))
        audit_log(conn, 'general', 'export dir permission check', 'result')

        new_dir = os.path.join(td, 'missing', 'nested-exports')
        path = export_audit(conn, out_dir=new_dir)
        assert os.path.exists(path)
        mode = stat.S_IMODE(os.stat(new_dir).st_mode)
        assert mode == 0o700, oct(mode)
        fmode = stat.S_IMODE(os.stat(path).st_mode)
        assert fmode == 0o600, oct(fmode)

        loose_dir = os.path.join(td, 'loose-exports')
        os.makedirs(loose_dir)
        os.chmod(loose_dir, 0o755)
        path = export_audit(conn, out_dir=loose_dir)
        assert os.path.exists(path)
        mode = stat.S_IMODE(os.stat(loose_dir).st_mode)
        assert mode == 0o700, oct(mode)
        fmode = stat.S_IMODE(os.stat(path).st_mode)
        assert fmode == 0o600, oct(fmode)
        conn.close()
""" + FOOTER,

    "export_collision": HEADER + """
def test():
    import json, os, tempfile
    from guardian_ai.db import init_database, audit_log, export_audit
    from guardian_ai.encryption import Encryption
    with tempfile.TemporaryDirectory() as td:
        conn = init_database(os.path.join(td, 't.db'))
        audit_log(conn, 'general', 'collision first', 'result one')
        first = export_audit(conn, out_dir=td)
        audit_log(conn, 'general', 'collision second', 'result two')
        second = export_audit(conn, out_dir=td)
        assert first != second
        assert os.path.exists(first)
        assert os.path.exists(second)

        enc = Encryption()
        def load(path):
            raw = open(path, encoding='utf-8').read()
            return json.loads(enc.decrypt(raw))
        first_payload = load(first)
        second_payload = load(second)
        first_requests = [e['request'] for e in first_payload['entries']]
        second_requests = [e['request'] for e in second_payload['entries']]
        assert first_requests == ['collision first']
        assert second_requests == ['collision first', 'collision second']
        conn.close()
""" + FOOTER,

    "export_snapshot_race": HEADER + """
def test():
    import json, os, tempfile, threading
    from guardian_ai.db import (init_database, audit_log, export_audit,
                                _chain_hash_version)
    from guardian_ai.encryption import Encryption
    with tempfile.TemporaryDirectory() as td:
        db = os.path.join(td, 't.db')
        conn = init_database(db)
        audit_log(conn, 'general', 'snapshot base', 'result')
        wconn = init_database(db)
        race = {'started': False, 'committed': False,
                'error': None, 'thread': None}

        def writer():
            try:
                audit_log(wconn, 'general', 'racing write', 'result')
                race['committed'] = True
            except Exception as e:
                race['error'] = repr(e)

        def trace(sql):
            if (not race['started']
                    and sql.startswith('SELECT COUNT(*) FROM audit_logs')):
                race['started'] = True
                thread = threading.Thread(target=writer)
                race['thread'] = thread
                thread.start()
                thread.join(0.3)

        conn.set_trace_callback(trace)
        try:
            path = export_audit(conn, out_dir=td)
        finally:
            conn.set_trace_callback(None)
        if race['thread'] is not None:
            race['thread'].join(5)
        assert race['started'] is True
        assert race['error'] is None
        assert race['committed'] is True

        raw = open(path, encoding='utf-8').read()
        payload = json.loads(Encryption().decrypt(raw))
        state = payload['chain_state']
        entries = payload['entries']
        assert len(entries) == state['row_count']
        prev = ''
        for entry in sorted(entries, key=lambda x: x['id']):
            stored = entry['chain_hash']
            assert _chain_hash_version(
                prev, entry['agent'], entry['request'], entry['result'],
                entry['timestamp'], stored, entry.get('latency_ms'),
                row_id=entry['id'])
            prev = stored
        assert prev == state['head']
        conn.close()
        wconn.close()
""" + FOOTER,

    "export_roundtrip_verify_scope": HEADER + """
def test():
    import json, subprocess, tempfile
    from pathlib import Path
    names = ('GUARDIANAI_KEY_SHIELDAI', 'SHIELDAI_KEY_SHIELDAI',
             'GUARDIANAI_KEY_AUDIT_CHAIN', 'SHIELDAI_KEY_AUDIT_CHAIN',
             'GUARDIANAI_KEY', 'SHIELDAI_KEY', 'GUARDIANAI_DATA_DIR')
    saved = {k: os.environ.pop(k, None) for k in names}
    try:
        with tempfile.TemporaryDirectory() as td:
            data_home = os.path.join(td, 'data')
            os.makedirs(data_home)
            os.environ['GUARDIANAI_DATA_DIR'] = data_home
            from guardian_ai.db import (init_database, audit_log, export_audit,
                                        _chain_hash, _update_chain_state)
            from guardian_ai.encryption import Encryption

            src_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')
            env = os.environ.copy()

            def cli_decrypt(path):
                cli = subprocess.run(
                    [sys.executable, os.path.join(src_dir, 'main.py'),
                     'decrypt', '--json', path],
                    capture_output=True, text=True, timeout=30, env=env)
                assert cli.returncode == 0, cli.stderr
                return json.loads(cli.stdout)

            conn = init_database(os.path.join(td, 'roundtrip.db'))
            audit_log(conn, 'general', 'roundtrip null-latency row', 'result',
                      latency_ms=None)
            export_path = export_audit(conn, out_dir=td)
            conn.close()

            original = cli_decrypt(export_path)
            assert original['ok'] is True, original
            assert original['v3_hash_rows'] == 1, original
            assert original['metadata_authenticated_rows'] == 1, original
            assert original['metadata_unauthenticated_rows'] == 0, original

            enc = Encryption()
            raw = Path(export_path).read_text(encoding='utf-8')
            payload = json.loads(enc.decrypt(raw))
            payload['entries'][0].pop('latency_ms')
            incomplete = os.path.join(td, 'missing-latency.enc')
            Path(incomplete).write_text(
                enc.encrypt(json.dumps(payload, ensure_ascii=False)),
                encoding='utf-8')
            missing = cli_decrypt(incomplete)
            assert missing['ok'] is False, missing
            assert missing['entries_ok'] is False, missing
            assert 'metadata' in missing['reason'], missing

            conn = init_database(os.path.join(td, 'legacy-v2.db'))
            ts = '2024-01-01 00:00:00'
            v2_hash = _chain_hash('', 'general', 'legacy export row',
                                  'result', ts)
            conn.execute(
                'INSERT INTO audit_logs (agent, request, result, timestamp, '
                'latency_ms, chain_hash) VALUES (?, ?, ?, ?, ?, ?)',
                ('general', 'legacy export row', 'result', ts, 555, v2_hash))
            conn.commit()
            _update_chain_state(conn)
            legacy_path = export_audit(conn, out_dir=td)
            conn.close()
            legacy = cli_decrypt(legacy_path)
            assert legacy['ok'] is True, legacy
            assert legacy['v2_hash_rows'] == 1, legacy
            assert legacy['metadata_authenticated_rows'] == 0, legacy
            assert legacy['metadata_unauthenticated_rows'] == 1, legacy

            import threading, urllib.request
            from http.server import ThreadingHTTPServer
            import guardian_ai.webui as webui
            srv = ThreadingHTTPServer(('127.0.0.1', 0), webui._Handler)
            srv.token = 'test-tok'
            thread = threading.Thread(target=srv.serve_forever, daemon=True)
            thread.start()
            try:
                port = srv.server_address[1]

                def ui_decrypt(path):
                    body = json.dumps({'path': path}).encode()
                    req = urllib.request.Request(
                        f'http://127.0.0.1:{port}/api/decrypt', data=body,
                        headers={'Content-Type': 'application/json',
                                 'X-Token': 'test-tok'}, method='POST')
                    with urllib.request.urlopen(req, timeout=10) as resp:  # nosec B310 - localhost test server
                        return json.loads(resp.read())

                ui_original = ui_decrypt(export_path)
                assert ui_original['ok'] is True, ui_original
                assert ui_original['metadata_authenticated_rows'] == 1, ui_original
                ui_missing = ui_decrypt(incomplete)
                assert ui_missing['ok'] is False, ui_missing
                assert 'metadata' in ui_missing['reason'], ui_missing
                ui_legacy = ui_decrypt(legacy_path)
                assert ui_legacy['ok'] is True, ui_legacy
                assert ui_legacy['metadata_unauthenticated_rows'] == 1, ui_legacy
            finally:
                srv.shutdown()
                srv.server_close()
    finally:
        os.environ.pop('GUARDIANAI_DATA_DIR', None)
        for k, v in saved.items():
            if v is not None:
                os.environ[k] = v
""" + FOOTER,

    "export_roundtrip_order_fidelity": HEADER + """
def test():
    import json, tempfile
    from pathlib import Path
    names = ('GUARDIANAI_KEY_SHIELDAI', 'SHIELDAI_KEY_SHIELDAI',
             'GUARDIANAI_KEY_AUDIT_CHAIN', 'SHIELDAI_KEY_AUDIT_CHAIN',
             'GUARDIANAI_KEY', 'SHIELDAI_KEY', 'GUARDIANAI_DATA_DIR')
    saved = {k: os.environ.pop(k, None) for k in names}
    try:
        with tempfile.TemporaryDirectory() as td:
            data_home = os.path.join(td, 'data')
            os.makedirs(data_home)
            os.environ['GUARDIANAI_DATA_DIR'] = data_home
            from guardian_ai.db import init_database, audit_log, export_audit
            from guardian_ai.encryption import Encryption

            conn = init_database(os.path.join(td, 'roundtrip-order.db'))
            probes = [
                ('unicode newline', '日本語🙂' + chr(10) + '改行',
                 '結果' + chr(13) + chr(10) + 'テスト', None),
                ('delimiter', 'a|x', 'x|y', 0),
                ('nul', 'before' + chr(0) + 'after',
                 'line1' + chr(10) + 'line2', 123),
            ]
            for _, request, result, latency in probes:
                audit_log(conn, 'general', request, result,
                          latency_ms=latency)
            rows = conn.execute(
                'SELECT id, agent, request, result, timestamp, latency_ms, '
                'chain_hash FROM audit_logs ORDER BY id').fetchall()
            export_path = export_audit(conn, out_dir=td)
            conn.close()

            payload = json.loads(Encryption().decrypt(
                Path(export_path).read_text(encoding='utf-8')))
            entries = payload['entries']
            actual_order = [entry['id'] for entry in entries]
            expected_order = [row[0] for row in rows]
            assert actual_order == expected_order, (
                f'export order {actual_order} != audit order {expected_order}')
            roundtrip = [tuple(entry[key] for key in
                               ('id', 'agent', 'request', 'result',
                                'timestamp', 'latency_ms', 'chain_hash'))
                         for entry in entries]
            assert roundtrip == rows
            assert payload['truncated'] is False
    finally:
        os.environ.pop('GUARDIANAI_DATA_DIR', None)
        for k, v in saved.items():
            if v is not None:
                os.environ[k] = v
""" + FOOTER,

    "backup_collision": HEADER + """
def test():
    import os, sqlite3, tempfile
    from guardian_ai.db import init_database, audit_log, backup_database
    with tempfile.TemporaryDirectory() as td:
        conn = init_database(os.path.join(td, 't.db'))
        audit_log(conn, 'general', 'backup collision first', 'result one')
        first = backup_database(conn, out_dir=td)
        audit_log(conn, 'general', 'backup collision second', 'result two')
        second = backup_database(conn, out_dir=td)
        assert first != second
        assert os.path.exists(first)
        assert os.path.exists(second)

        def requests(path):
            snap = sqlite3.connect(path)
            try:
                return [r[0] for r in snap.execute(
                    'SELECT request FROM audit_logs ORDER BY id')]
            finally:
                snap.close()
        assert requests(first) == ['backup collision first']
        assert requests(second) == ['backup collision first',
                                    'backup collision second']
        conn.close()
""" + FOOTER,

    "backup_outdated_verify": HEADER + """
def test():
    import base64, json, os, shutil, sqlite3, subprocess, tempfile
    from guardian_ai.db import (init_database, audit_log, backup_database,
                                verify_backup_chain)

    key = base64.b64encode(b'O' * 32).decode()
    saved_key = os.environ.get('GUARDIANAI_KEY_AUDIT_CHAIN')
    saved_data_dir = os.environ.get('GUARDIANAI_DATA_DIR')
    os.environ['GUARDIANAI_KEY_AUDIT_CHAIN'] = key
    try:
        with tempfile.TemporaryDirectory() as td:
            os.environ['GUARDIANAI_DATA_DIR'] = td
            live_path = os.path.join(td, 'shield_ai.db')
            live = init_database(live_path)
            audit_log(live, 'general', 'before backup', 'result one')
            backup = backup_database(live, out_dir=td)

            snap = sqlite3.connect(f'file:{backup}?mode=ro', uri=True)
            try:
                current = verify_backup_chain(snap, live)
            finally:
                snap.close()
            assert current['ok'] is True
            assert current['backup_status'] == 'current'

            audit_log(live, 'general', 'post-backup record', 'result two')
            snap = sqlite3.connect(f'file:{backup}?mode=ro', uri=True)
            try:
                stale = verify_backup_chain(snap, live)
            finally:
                snap.close()
            assert stale['ok'] is False
            assert stale['backup_status'] == 'outdated'
            assert stale['backup_entries'] == 1
            assert stale['live_entries'] == 2
            assert 'erase 1 newer entry' in stale['reason']

            src = os.path.abspath(os.path.join(
                os.path.dirname(os.path.abspath(__file__)), '..'))
            cp = subprocess.run(
                [sys.executable, os.path.join(src, 'main.py'),
                 'verify', backup, '--json'],
                env=os.environ.copy(), text=True, capture_output=True,
                timeout=20)
            assert cp.returncode == 0, cp.stderr
            cli = json.loads(cp.stdout)
            assert cli['ok'] is False
            assert cli['backup_status'] == 'outdated'
            assert cli['file'] == backup

            newer = backup_database(live, out_dir=td)
            live.close()
            shutil.copyfile(backup, live_path)
            restored = init_database(live_path)
            snap = sqlite3.connect(f'file:{newer}?mode=ro', uri=True)
            try:
                rolled_back = verify_backup_chain(snap, restored)
            finally:
                snap.close()
            assert rolled_back['ok'] is False
            assert rolled_back['backup_status'] == 'newer-than-live'
            assert 'rolled back' in rolled_back['reason']

            audit_log(restored, 'general', 'post-restore record', 'result three')
            snap = sqlite3.connect(f'file:{newer}?mode=ro', uri=True)
            try:
                diverged = verify_backup_chain(snap, restored)
            finally:
                snap.close()
                restored.close()
            assert diverged['ok'] is False
            assert diverged['backup_status'] == 'diverged'
            assert 'diverges' in diverged['reason'] or 'differs' in diverged['reason']
    finally:
        if saved_key is None:
            os.environ.pop('GUARDIANAI_KEY_AUDIT_CHAIN', None)
        else:
            os.environ['GUARDIANAI_KEY_AUDIT_CHAIN'] = saved_key
        if saved_data_dir is None:
            os.environ.pop('GUARDIANAI_DATA_DIR', None)
        else:
            os.environ['GUARDIANAI_DATA_DIR'] = saved_data_dir
""" + FOOTER,

    "backup_export_evidence_scope": HEADER + """
def test():
    import base64, json, os, sqlite3, tempfile
    from pathlib import Path
    from guardian_ai.db import (init_database, audit_log, backup_database,
                                export_audit)
    from guardian_ai.encryption import Encryption

    key = base64.b64encode(b'Q' * 32).decode()
    saved_key = os.environ.get('GUARDIANAI_KEY_AUDIT_CHAIN')
    saved_data_dir = os.environ.get('GUARDIANAI_DATA_DIR')
    os.environ['GUARDIANAI_KEY_AUDIT_CHAIN'] = key
    try:
        with tempfile.TemporaryDirectory() as td:
            os.environ['GUARDIANAI_DATA_DIR'] = td
            conn = init_database(os.path.join(td, 'shield_ai.db'))
            audit_log(conn, 'general', 'scope one', 'result one')
            audit_log(conn, 'general', 'scope two', 'result two')

            # the machine-local evidence really exists on this machine,
            # so its absence from the backup is a scope decision, not
            # an accident of an empty store.
            store = Path(td) / '.shield_keys' / 'audit_chain_highwater.db'
            assert store.is_file(), store

            out = Path(td) / 'out'
            out.mkdir()
            backup = backup_database(conn, out_dir=str(out))
            created = [p.name for p in out.iterdir()]
            assert created == [Path(backup).name], created
            snap = sqlite3.connect(backup)
            try:
                tables = {r[0] for r in snap.execute(
                    'SELECT name FROM sqlite_master '
                    'WHERE type IN (\\'table\\', \\'view\\')')}
            finally:
                snap.close()
            assert 'audit_logs' in tables and 'chain_state' in tables, tables
            evidence_tables = {t for t in tables
                               if t.startswith('chain_highwater')}
            assert evidence_tables == set(), evidence_tables

            enc = export_audit(conn, out_dir=str(out))
            payload = json.loads(Encryption().decrypt(
                Path(enc).read_text(encoding='utf-8')))
            assert set(payload) == {'chain_state', 'truncated', 'entries',
                                    'work_record_unverified',
                                    'work_record'}, set(payload)
            assert payload['chain_state']['row_count'] == 2, payload
            conn.close()
    finally:
        if saved_key is None:
            os.environ.pop('GUARDIANAI_KEY_AUDIT_CHAIN', None)
        else:
            os.environ['GUARDIANAI_KEY_AUDIT_CHAIN'] = saved_key
        if saved_data_dir is None:
            os.environ.pop('GUARDIANAI_DATA_DIR', None)
        else:
            os.environ['GUARDIANAI_DATA_DIR'] = saved_data_dir
""" + FOOTER,

    "restore_current_backup_verify": HEADER + """
def test():
    import base64, os, shutil, tempfile
    from guardian_ai.db import (init_database, audit_log, backup_database,
                                verify_audit_chain)

    key = base64.b64encode(b'R' * 32).decode()
    saved_key = os.environ.get('GUARDIANAI_KEY_AUDIT_CHAIN')
    saved_data_dir = os.environ.get('GUARDIANAI_DATA_DIR')
    os.environ['GUARDIANAI_KEY_AUDIT_CHAIN'] = key
    try:
        with tempfile.TemporaryDirectory() as td:
            os.environ['GUARDIANAI_DATA_DIR'] = td
            live_path = os.path.join(td, 'shield_ai.db')
            live = init_database(live_path)
            for i in range(3):
                audit_log(live, 'general', f'current {i}', f'result {i}')
            backup = backup_database(live, out_dir=td)
            live.close()

            # manual restore of the CURRENT backup over the live DB:
            # the machine-local evidence still applies and the chain
            # verifies clean against the untouched anchor.
            shutil.copyfile(backup, live_path)
            restored = init_database(live_path)
            v = verify_audit_chain(restored)
            assert v['ok'] is True, v
            assert v['highwater_anchor'] is True, v
            assert v['highwater_tip_id'] == 3, v
            restored.close()
    finally:
        if saved_key is None:
            os.environ.pop('GUARDIANAI_KEY_AUDIT_CHAIN', None)
        else:
            os.environ['GUARDIANAI_KEY_AUDIT_CHAIN'] = saved_key
        if saved_data_dir is None:
            os.environ.pop('GUARDIANAI_DATA_DIR', None)
        else:
            os.environ['GUARDIANAI_DATA_DIR'] = saved_data_dir
""" + FOOTER,

    "restore_fresh_machine_evidence_adoption": HEADER + """
def test():
    import base64, os, shutil, tempfile, warnings
    from pathlib import Path
    from guardian_ai.db import (init_database, audit_log, backup_database,
                                verify_audit_chain)

    key = base64.b64encode(b'S' * 32).decode()
    saved_key = os.environ.get('GUARDIANAI_KEY_AUDIT_CHAIN')
    saved_data_dir = os.environ.get('GUARDIANAI_DATA_DIR')
    os.environ['GUARDIANAI_KEY_AUDIT_CHAIN'] = key
    try:
        with tempfile.TemporaryDirectory() as origin:
            os.environ['GUARDIANAI_DATA_DIR'] = origin
            live = init_database(os.path.join(origin, 'shield_ai.db'))
            for i in range(3):
                audit_log(live, 'general', f'origin {i}', f'result {i}')
            older = backup_database(live, out_dir=origin)
            audit_log(live, 'general', 'origin 3', 'result 3')
            current = backup_database(live, out_dir=origin)
            live.close()

            # Fresh machine, current backup, DB file only: no evidence
            # is imported. The chain is adopted trust-on-first-use -
            # visibly (RuntimeWarning + a signed re-anchor event whose
            # continuity is honestly unproven) - and then verifies.
            with tempfile.TemporaryDirectory() as fresh:
                os.environ['GUARDIANAI_DATA_DIR'] = fresh
                dst = os.path.join(fresh, 'shield_ai.db')
                shutil.copyfile(current, dst)
                with warnings.catch_warnings(record=True) as caught:
                    warnings.simplefilter('always')
                    conn = init_database(dst)
                assert any('trust-on-first-use' in str(w.message)
                           for w in caught), [str(w.message) for w in caught]
                v = verify_audit_chain(conn)
                assert v['ok'] is True, v
                assert v['highwater_anchor'] is True, v
                assert v['highwater_trust_on_first_use_events'] >= 1, v
                latest = v['highwater_trust_on_first_use_latest']
                assert latest['continuity_before_anchor_independently_proven'] is False, latest
                store = Path(fresh) / '.shield_keys' / 'audit_chain_highwater.db'
                assert store.is_file(), store
                conn.close()

            # Fresh machine, OLDER backup: also adopted and green. The
            # origin chain's 4th entry leaves no trace - a backup alone
            # cannot prove cross-machine continuity (spec:
            # docs/ARCHITECTURE.md, Forensic evidence scope).
            with tempfile.TemporaryDirectory() as fresh_old:
                os.environ['GUARDIANAI_DATA_DIR'] = fresh_old
                dst = os.path.join(fresh_old, 'shield_ai.db')
                shutil.copyfile(older, dst)
                with warnings.catch_warnings():
                    warnings.simplefilter('ignore')
                    conn = init_database(dst)
                v = verify_audit_chain(conn)
                assert v['ok'] is True, v
                assert v['entries'] == 3, v
                assert v['highwater_trust_on_first_use_events'] >= 1, v
                conn.close()
    finally:
        if saved_key is None:
            os.environ.pop('GUARDIANAI_KEY_AUDIT_CHAIN', None)
        else:
            os.environ['GUARDIANAI_KEY_AUDIT_CHAIN'] = saved_key
        if saved_data_dir is None:
            os.environ.pop('GUARDIANAI_DATA_DIR', None)
        else:
            os.environ['GUARDIANAI_DATA_DIR'] = saved_data_dir
""" + FOOTER,

    "anchor_rows_retained_per_path": HEADER + """
def test():
    import base64, os, shutil, sqlite3, tempfile, warnings
    from pathlib import Path
    from guardian_ai.db import (init_database, audit_log,
                                verify_audit_chain)

    key = base64.b64encode(b'T' * 32).decode()
    saved_key = os.environ.get('GUARDIANAI_KEY_AUDIT_CHAIN')
    saved_data_dir = os.environ.get('GUARDIANAI_DATA_DIR')
    os.environ['GUARDIANAI_KEY_AUDIT_CHAIN'] = key
    try:
        with tempfile.TemporaryDirectory() as td:
            os.environ['GUARDIANAI_DATA_DIR'] = td
            pa = os.path.join(td, 'a', 'shield_ai.db')
            Path(pa).parent.mkdir(parents=True)
            conn = init_database(pa)
            for i in range(3):
                audit_log(conn, 'general', f'a {i}', f'result {i}')
            conn.close()

            # DB path change (manual copy, same machine and keys):
            # the new path is adopted trust-on-first-use and the old
            # path's anchor row stays in the store.
            pb = os.path.join(td, 'b', 'shield_ai.db')
            Path(pb).parent.mkdir(parents=True)
            shutil.copyfile(pa, pb)
            with warnings.catch_warnings():
                warnings.simplefilter('ignore')
                conn = init_database(pb)
            audit_log(conn, 'general', 'b 3', 'result 3')
            v = verify_audit_chain(conn)
            assert v['ok'] is True and v['highwater_tip_id'] == 4, v
            conn.close()

            store = Path(td) / '.shield_keys' / 'audit_chain_highwater.db'
            hw = sqlite3.connect(str(store))
            try:
                rows = {r[0]: r[1] for r in hw.execute(
                    'SELECT db_path, tip_id FROM chain_highwater')}
            finally:
                hw.close()
            assert rows == {str(Path(pa).resolve()): 3,
                            str(Path(pb).resolve()): 4}, rows

            # the retained (orphan) row still validates path A exactly
            conn = init_database(pa)
            v = verify_audit_chain(conn)
            assert v['ok'] is True and v['highwater_tip_id'] == 3, v
            conn.close()

            # and it does not bless a stale copy at path B: B's own
            # anchor still detects the rollback.
            shutil.copyfile(pa, pb)
            with warnings.catch_warnings():
                warnings.simplefilter('ignore')
                conn = init_database(pb)
            v = verify_audit_chain(conn)
            assert v['ok'] is False and v['rollback_detected'] is True, v
            conn.close()
    finally:
        if saved_key is None:
            os.environ.pop('GUARDIANAI_KEY_AUDIT_CHAIN', None)
        else:
            os.environ['GUARDIANAI_KEY_AUDIT_CHAIN'] = saved_key
        if saved_data_dir is None:
            os.environ.pop('GUARDIANAI_DATA_DIR', None)
        else:
            os.environ['GUARDIANAI_DATA_DIR'] = saved_data_dir
""" + FOOTER,

    "verify_backup_discloses_live_tofu_anchor": HEADER + """
def test():
    import base64, os, shutil, sqlite3, tempfile, warnings
    from guardian_ai.db import (init_database, audit_log, backup_database,
                                verify_backup_chain,
                                audit_chain_evidence_advisories)

    key = base64.b64encode(b'U' * 32).decode()
    saved_key = os.environ.get('GUARDIANAI_KEY_AUDIT_CHAIN')
    saved_data_dir = os.environ.get('GUARDIANAI_DATA_DIR')
    os.environ['GUARDIANAI_KEY_AUDIT_CHAIN'] = key
    try:
        with tempfile.TemporaryDirectory() as origin:
            os.environ['GUARDIANAI_DATA_DIR'] = origin
            conn = init_database(os.path.join(origin, 'shield_ai.db'))
            for i in range(3):
                audit_log(conn, 'general', f'origin {i}', f'result {i}')
            foreign = backup_database(conn, out_dir=origin)
            conn.close()

            # Fresh machine, same key material: the backup file is
            # adopted as the live DB trust-on-first-use. A 'current'
            # verdict against that live chain must disclose the
            # adoption - the match proves equality with the adopted
            # chain, not continuity before its local anchor.
            with tempfile.TemporaryDirectory() as fresh:
                os.environ['GUARDIANAI_DATA_DIR'] = fresh
                dst = os.path.join(fresh, 'shield_ai.db')
                shutil.copyfile(foreign, dst)
                with warnings.catch_warnings():
                    warnings.simplefilter('ignore')
                    live = init_database(dst)
                snap = sqlite3.connect(f'file:{foreign}?mode=ro',
                                       uri=True)
                try:
                    v = verify_backup_chain(snap, live)
                finally:
                    snap.close()
                assert v['ok'] is True, v
                assert v['backup_status'] == 'current', v
                assert v['live_anchor_trust_on_first_use'] is True, v
                assert v['live_trust_on_first_use_events'] >= 1, v
                codes = [a['code'] for a in
                         audit_chain_evidence_advisories(v)]
                assert 'live_anchor_trust_on_first_use' in codes, codes
                live.close()

            # Control: a same-machine current backup whose live chain
            # was never adopted carries no such disclosure.
            with tempfile.TemporaryDirectory() as home:
                os.environ['GUARDIANAI_DATA_DIR'] = home
                live = init_database(os.path.join(home, 'shield_ai.db'))
                for i in range(2):
                    audit_log(live, 'general', f'home {i}', f'result {i}')
                own = backup_database(live, out_dir=home)
                snap = sqlite3.connect(f'file:{own}?mode=ro', uri=True)
                try:
                    v = verify_backup_chain(snap, live)
                finally:
                    snap.close()
                assert v['ok'] is True, v
                assert v['backup_status'] == 'current', v
                assert 'live_anchor_trust_on_first_use' not in v, v
                codes = [a['code'] for a in
                         audit_chain_evidence_advisories(v)]
                assert 'live_anchor_trust_on_first_use' not in codes, codes
                live.close()
    finally:
        if saved_key is None:
            os.environ.pop('GUARDIANAI_KEY_AUDIT_CHAIN', None)
        else:
            os.environ['GUARDIANAI_KEY_AUDIT_CHAIN'] = saved_key
        if saved_data_dir is None:
            os.environ.pop('GUARDIANAI_DATA_DIR', None)
        else:
            os.environ['GUARDIANAI_DATA_DIR'] = saved_data_dir
""" + FOOTER,

    "webui_no_backup_verify_surface": HEADER + """
def test():
    import base64, json, os, shutil, tempfile, threading
    import urllib.error, urllib.request, warnings
    from http.server import ThreadingHTTPServer
    from pathlib import Path
    from guardian_ai.db import (init_database, audit_log, backup_database,
                                verify_audit_chain)

    key = base64.b64encode(b'V' * 32).decode()
    saved = {k: os.environ.get(k) for k in
             ('GUARDIANAI_KEY_AUDIT_CHAIN', 'GUARDIANAI_DATA_DIR')}
    os.environ['GUARDIANAI_KEY_AUDIT_CHAIN'] = key
    try:
        with tempfile.TemporaryDirectory() as origin, \\
             tempfile.TemporaryDirectory() as fresh:
            os.environ['GUARDIANAI_DATA_DIR'] = origin
            conn = init_database(os.path.join(origin, 'shield_ai.db'))
            for i in range(3):
                audit_log(conn, 'general', f'origin {i}', f'result {i}')
            foreign = backup_database(conn, out_dir=origin)
            conn.close()

            # Fresh machine: the foreign backup becomes the live DB,
            # adopted trust-on-first-use. This is the scenario where
            # a 'current' backup verdict borrows credibility the
            # local anchor does not have - the CLI verify <file>
            # discloses the adoption (live_anchor_trust_on_first_use).
            # The web UI must not grow a backup verdict that lacks
            # that disclosure; today it has no backup-verdict surface
            # at all, and this test pins that boundary.
            os.environ['GUARDIANAI_DATA_DIR'] = fresh
            dst = os.path.join(fresh, 'shield_ai.db')
            shutil.copyfile(foreign, dst)
            with warnings.catch_warnings():
                warnings.simplefilter('ignore')
                live = init_database(dst)
            direct = verify_audit_chain(live)
            assert direct['ok'] is True, direct
            assert direct['highwater_trust_on_first_use_events'] >= 1, \\
                direct
            live.close()

            import guardian_ai.webui as webui
            real_init = webui.init_database
            webui.init_database = lambda: real_init(dst)
            srv = ThreadingHTTPServer(('127.0.0.1', 0), webui._Handler)
            srv.token = 'test-tok'

            class Executor:
                llm = None

            srv.executor = Executor()
            thread = threading.Thread(target=srv.serve_forever,
                                      daemon=True)
            thread.start()
            try:
                port = srv.server_address[1]

                def call(path, method='GET', body=None):
                    data = (json.dumps(body).encode()
                            if body is not None else None)
                    req = urllib.request.Request(
                        f'http://127.0.0.1:{port}{path}', data=data,
                        headers={'Content-Type': 'application/json',
                                 'X-Token': 'test-tok'}, method=method)
                    try:
                        with urllib.request.urlopen(req, timeout=10) as resp:
                            return resp.status, json.loads(resp.read())
                    except urllib.error.HTTPError as e:
                        return e.code, {}

                # /api/verify is the LIVE chain's own result, verbatim:
                # the TOFU adoption is visible in it, and no
                # backup-verdict fields exist that could pronounce a
                # backup 'current' without the CLI's disclosure.
                st, v = call('/api/verify')
                assert st == 200, st
                assert v['ok'] is True, v
                assert v['entries'] == 3, v
                assert v['highwater_trust_on_first_use_events'] >= 1, v
                assert 'backup_status' not in v, v
                assert 'live_anchor_trust_on_first_use' not in v, v
                assert 'backup_entries' not in v, v

                # /api/status is the other verification-shaped
                # surface: its chain is the LIVE chain's tip + full
                # verification with the same evidence advisories.
                # It too must stay free of any backup verdict - the
                # ambient badge must not pronounce the imported
                # backup 'current' either.
                st, s = call('/api/status')
                assert st == 200, st
                chain = s.get('chain') or {}
                assert chain.get('ok') is True, chain
                codes = [a.get('code') for a in
                         chain.get('evidence_advisories') or []]
                assert 'live_anchor_trust_on_first_use' not in codes, \\
                    codes
                status_blob = json.dumps(s)
                assert 'backup_status' not in status_blob, status_blob
                assert 'live_anchor_trust_on_first_use' not in \\
                    status_blob, status_blob
                assert 'backup_entries' not in status_blob, status_blob

                # /api/backup only creates a snapshot of the live DB:
                # the path plus whether the LIVE chain was broken at
                # snapshot time - never a verdict about a backup file.
                st, b = call('/api/backup', 'POST', {})
                assert st == 200, st
                assert set(b) == {'path', 'chain_broken'}, b
                assert b['chain_broken'] is False, b

                # No backup-verify route: POST /api/verify is not a
                # handled path.
                st, _ = call('/api/verify', 'POST', {'path': foreign})
                assert st == 404, st
            finally:
                srv.shutdown()
                srv.server_close()
                webui.init_database = real_init

            # The direct pin: wiring backup verification into the
            # web UI must consciously revisit the disclosure, so the
            # module must not reference the backup verifier or its
            # verdict field.
            src = Path(webui.__file__).read_text(encoding='utf-8')
            assert 'verify_backup_chain' not in src
            assert 'backup_status' not in src
    finally:
        for k, v in saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
""" + FOOTER,

    "mcp_no_backup_verify_surface": HEADER + """
def test():
    import base64, json, os, shutil, subprocess, sys, tempfile, warnings
    from pathlib import Path
    from guardian_ai.db import (init_database, audit_log, backup_database,
                                verify_audit_chain)

    key = base64.b64encode(b'V' * 32).decode()
    saved = {k: os.environ.get(k) for k in
             ('GUARDIANAI_KEY_AUDIT_CHAIN', 'GUARDIANAI_DATA_DIR')}
    os.environ['GUARDIANAI_KEY_AUDIT_CHAIN'] = key
    try:
        with tempfile.TemporaryDirectory() as origin, \\
             tempfile.TemporaryDirectory() as fresh:
            os.environ['GUARDIANAI_DATA_DIR'] = origin
            conn = init_database(os.path.join(origin, 'shield_ai.db'))
            for i in range(3):
                audit_log(conn, 'general', f'origin {i}', f'result {i}')
            foreign = backup_database(conn, out_dir=origin)
            conn.close()

            # Same scenario as the web UI boundary test: the foreign
            # backup becomes the live DB on a fresh machine, adopted
            # trust-on-first-use. A backup verdict ('current')
            # pronounced against this live chain would borrow
            # credibility the local anchor does not have - the CLI
            # verify <file> discloses the adoption
            # (live_anchor_trust_on_first_use). The MCP surface must
            # not grow such a verdict; today audit_integrity returns
            # the live chain's own verify result only, and this test
            # pins that boundary with a real stdio round-trip.
            os.environ['GUARDIANAI_DATA_DIR'] = fresh
            dst = os.path.join(fresh, 'shield_ai.db')
            shutil.copyfile(foreign, dst)
            with warnings.catch_warnings():
                warnings.simplefilter('ignore')
                live = init_database(dst)
            direct = verify_audit_chain(live)
            assert direct['ok'] is True, direct
            assert direct['highwater_trust_on_first_use_events'] >= 1, \\
                direct
            live.close()

            src = os.path.abspath(os.path.join(
                os.path.dirname(os.path.abspath(__file__)), '..'))
            env = dict(os.environ, PYTHONPATH=src)
            env['GUARDIANAI_DATA_DIR'] = fresh
            env['GUARDIANAI_KEY_AUDIT_CHAIN'] = key
            proc = subprocess.Popen(
                [sys.executable, '-m', 'guardian_ai.mcp_server'],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                text=True, encoding='utf-8', env=env)
            requests = [
                {"jsonrpc": "2.0", "id": 1, "method": "initialize",
                 "params": {"protocolVersion": "2024-11-05"}},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
                {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                 "params": {"name": "audit_integrity", "arguments": {}}},
                # Hostile arguments: the tool takes no path parameter,
                # so none of these may redirect it at the backup file.
                {"jsonrpc": "2.0", "id": 4, "method": "tools/call",
                 "params": {"name": "audit_integrity",
                            "arguments": {"path": foreign}}},
                {"jsonrpc": "2.0", "id": 5, "method": "tools/call",
                 "params": {"name": "audit_integrity",
                            "arguments": {"db_path": foreign,
                                          "file": foreign}}},
                {"jsonrpc": "2.0", "id": 6, "method": "tools/call",
                 "params": {"name": "verify_backup",
                            "arguments": {"path": foreign}}},
            ]
            payload = "\\n".join(json.dumps(r) for r in requests) + "\\n"
            out, _ = proc.communicate(payload, timeout=60)
            assert proc.returncode == 0, proc.returncode
            by_id = {}
            for line in out.splitlines():
                msg = json.loads(line)
                by_id[msg["id"]] = msg

            # The tool set is exactly the read-only five, and
            # audit_integrity's schema declares no parameter at all.
            tools = {t["name"]: t for t in by_id[2]["result"]["tools"]}
            assert set(tools) == {"classify_request", "scan_sensitive",
                                  "redact_text", "audit_integrity",
                                  "list_agents"}, set(tools)
            assert tools["audit_integrity"]["inputSchema"][
                "properties"] == {}

            def body(req_id):
                result = by_id[req_id]["result"]
                assert result["isError"] is False, result
                return result["content"][0]["text"]

            raw = body(3)
            result = json.loads(raw)
            # The result is the LIVE chain's verify, verbatim in
            # shape: the TOFU adoption is visible in it, and no
            # backup-verdict fields exist that could pronounce the
            # foreign backup 'current' without the CLI's disclosure.
            assert set(result) == {"ok", "quick_check", "audit_entries",
                                   "chain"}, result
            assert result["ok"] is True, result
            assert result["audit_entries"] == 3, result
            assert result["chain"]["entries"] == 3, result
            assert result["chain"][
                "highwater_trust_on_first_use_events"] >= 1, result
            assert 'backup_status' not in raw
            assert 'live_anchor_trust_on_first_use' not in raw
            assert 'backup_entries' not in raw

            # Path-shaped arguments are ignored: the answers are the
            # no-argument answer, about the default live DB only.
            assert json.loads(body(4)) == result
            assert json.loads(body(5)) == result

            # No backup tool is reachable under any name.
            assert by_id[6]["result"]["isError"] is True

            # The direct pin: wiring backup verification into the
            # MCP server must consciously revisit the disclosure, so
            # the module must not reference the backup verifier or
            # its verdict field.
            import guardian_ai.mcp_server as mcp_server
            src_text = Path(mcp_server.__file__).read_text(
                encoding='utf-8')
            assert 'verify_backup_chain' not in src_text
            assert 'backup_status' not in src_text
    finally:
        for k, v in saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
""" + FOOTER,

    "cli_status_json_no_backup_verdict": HEADER + """
def test():
    import base64, json, os, shutil, subprocess, sys, tempfile, warnings
    from guardian_ai import __version__
    from guardian_ai.db import (init_database, audit_log, backup_database,
                                verify_audit_chain)

    key = base64.b64encode(b'V' * 32).decode()
    saved = {k: os.environ.get(k) for k in
             ('GUARDIANAI_KEY_AUDIT_CHAIN', 'GUARDIANAI_DATA_DIR')}
    os.environ['GUARDIANAI_KEY_AUDIT_CHAIN'] = key
    try:
        with tempfile.TemporaryDirectory() as origin, \\
             tempfile.TemporaryDirectory() as fresh:
            os.environ['GUARDIANAI_DATA_DIR'] = origin
            conn = init_database(os.path.join(origin, 'shield_ai.db'))
            for i in range(3):
                audit_log(conn, 'general', f'origin {i}', f'result {i}')
            foreign = backup_database(conn, out_dir=origin)
            conn.close()

            # Same scenario as the web UI / MCP boundary tests: the
            # foreign backup becomes the live DB on a fresh machine,
            # adopted trust-on-first-use. CLI `status --json` is the
            # third verification-shaped surface: it documents itself
            # as 'audit_integrity as JSON' - the same live-chain
            # check the MCP audit_integrity tool returns - plus the
            # product version. It takes no file argument (the exact
            # command string is the whole surface), so it
            # structurally cannot pronounce a verdict about a
            # backup file. This test pins that boundary with a real
            # CLI run, the same way the sibling surfaces are pinned.
            os.environ['GUARDIANAI_DATA_DIR'] = fresh
            dst = os.path.join(fresh, 'shield_ai.db')
            shutil.copyfile(foreign, dst)
            with warnings.catch_warnings():
                warnings.simplefilter('ignore')
                live = init_database(dst)
            direct = verify_audit_chain(live)
            assert direct['ok'] is True, direct
            assert direct['highwater_trust_on_first_use_events'] >= 1, \\
                direct
            live.close()

            src = os.path.abspath(os.path.join(
                os.path.dirname(os.path.abspath(__file__)), '..'))
            cp = subprocess.run(
                [sys.executable, os.path.join(src, 'main.py'),
                 'status', '--json'],
                env=os.environ.copy(), text=True, capture_output=True,
                timeout=60)
            assert cp.returncode == 0, cp.stderr
            result = json.loads(cp.stdout)
            # The shape is audit_integrity() verbatim plus version -
            # the same live-chain result the MCP tool returns.
            assert set(result) == {"ok", "quick_check", "audit_entries",
                                   "chain", "version"}, result
            assert result["ok"] is True, result
            assert result["audit_entries"] == 3, result
            assert result["version"] == __version__, result
            assert result["chain"]["entries"] == 3, result
            # The TOFU adoption stays visible in the live result...
            assert result["chain"][
                "highwater_trust_on_first_use_events"] >= 1, result
            # ...and no backup-verdict vocabulary exists that could
            # pronounce the imported backup 'current' without the
            # verify <file> disclosure.
            assert 'backup_status' not in cp.stdout
            assert 'live_anchor_trust_on_first_use' not in cp.stdout
            assert 'backup_entries' not in cp.stdout
    finally:
        for k, v in saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
""" + FOOTER,

    "backup_incompatible_format_verify": HEADER + """
def test():
    import base64, json, os, shutil, sqlite3, subprocess, tempfile
    from guardian_ai.db import (init_database, audit_log, backup_database,
                                record_tasks, verify_backup_chain)

    key = base64.b64encode(b'P' * 32).decode()
    saved_key = os.environ.get('GUARDIANAI_KEY_AUDIT_CHAIN')
    saved_data_dir = os.environ.get('GUARDIANAI_DATA_DIR')
    os.environ['GUARDIANAI_KEY_AUDIT_CHAIN'] = key
    try:
        with tempfile.TemporaryDirectory() as td:
            os.environ['GUARDIANAI_DATA_DIR'] = td
            live_path = os.path.join(td, 'shield_ai.db')
            live = init_database(live_path)
            entry_id = audit_log(live, 'general', 'format probe', 'result')
            record_tasks(live, 'general', 'simple',
                         [{'type': 'think', 'description': 'format probe step'}],
                         [{'step': 'think', 'status': 'ok'}],
                         audit_entry_id=entry_id)
            backup = backup_database(live, out_dir=td)

            old = os.path.join(td, 'old-hmac-format.db')
            shutil.copyfile(backup, old)
            raw = sqlite3.connect(old)
            rows = raw.execute(
                'SELECT id, task_id, agent, status, priority, created_at '
                'FROM task_queue ORDER BY id').fetchall()
            raw.execute('DROP TABLE task_queue')
            raw.execute('''CREATE TABLE task_queue (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                task_id INTEGER NOT NULL,
                agent TEXT NOT NULL,
                status TEXT DEFAULT 'pending',
                priority TEXT DEFAULT 'medium',
                created_at TEXT DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (task_id) REFERENCES tasks (id))''')
            raw.executemany(
                'INSERT INTO task_queue (id, task_id, agent, status, priority, created_at) '
                'VALUES (?, ?, ?, ?, ?, ?)', rows)
            raw.commit()
            raw.close()

            snap = sqlite3.connect(f'file:{old}?mode=ro', uri=True)
            try:
                v = verify_backup_chain(snap, live)
            finally:
                snap.close()
            assert v['ok'] is False
            assert v['backup_status'] == 'incompatible-format'
            assert v['format_incompatible'] is True
            assert 'schema is not readable' in v['reason']
            assert 'row_hmac' in v['reason']

            src = os.path.abspath(os.path.join(
                os.path.dirname(os.path.abspath(__file__)), '..'))
            cp = subprocess.run(
                [sys.executable, os.path.join(src, 'main.py'),
                 'verify', old, '--json'],
                env=os.environ.copy(), text=True, capture_output=True,
                timeout=20)
            assert cp.returncode == 0, cp.stderr
            cli = json.loads(cp.stdout)
            assert cli['ok'] is False
            assert cli['backup_status'] == 'incompatible-format'
            assert cli['format_incompatible'] is True
            assert cli['file'] == old
            live.close()
    finally:
        if saved_key is None:
            os.environ.pop('GUARDIANAI_KEY_AUDIT_CHAIN', None)
        else:
            os.environ['GUARDIANAI_KEY_AUDIT_CHAIN'] = saved_key
        if saved_data_dir is None:
            os.environ.pop('GUARDIANAI_DATA_DIR', None)
        else:
            os.environ['GUARDIANAI_DATA_DIR'] = saved_data_dir
""" + FOOTER,

    "restore_structural_corruption_verify": HEADER + """
def test():
    import os, shutil, tempfile
    from guardian_ai.db import (init_database, audit_log, backup_database,
                                verify_audit_chain)

    saved_data_dir = os.environ.get('GUARDIANAI_DATA_DIR')
    try:
        with tempfile.TemporaryDirectory() as td:
            os.environ['GUARDIANAI_DATA_DIR'] = td
            live_path = os.path.join(td, 'shield_ai.db')
            live = init_database(live_path)
            audit_log(live, 'general', 'before restore', 'result one')
            backup = backup_database(live, out_dir=td)
            live.close()

            shutil.copyfile(backup, live_path)
            raw = bytearray(open(live_path, 'rb').read())
            raw[32:36] = (999).to_bytes(4, 'big')
            open(live_path, 'wb').write(raw)

            restored = init_database(live_path)
            try:
                quick = restored.execute('PRAGMA quick_check').fetchone()[0]
                assert quick != 'ok'
                v = verify_audit_chain(restored)
            finally:
                restored.close()
            assert v['ok'] is False
            assert 'sqlite quick_check failed' in v['reason']
    finally:
        if saved_data_dir is None:
            os.environ.pop('GUARDIANAI_DATA_DIR', None)
        else:
            os.environ['GUARDIANAI_DATA_DIR'] = saved_data_dir
""" + FOOTER,

    "backup_perm": HEADER + """
def test():
    import os, tempfile
    from guardian_ai.db import init_database, audit_log, backup_database
    with tempfile.TemporaryDirectory() as td:
        conn = init_database(os.path.join(td, 't.db'))
        audit_log(conn, 'general', 'backup permission check', 'result')
        path = backup_database(conn, out_dir=td)
        assert os.path.exists(path)
        if os.name != 'nt':
            mode = os.stat(path).st_mode & 0o777
            assert mode == 0o600, oct(mode)
        conn.close()
""" + FOOTER,

    "backup_dir_perm": HEADER + """
import stat, tempfile
from pathlib import Path
def test():
    if os.name == 'nt':
        return
    from guardian_ai.db import init_database, audit_log, backup_database
    with tempfile.TemporaryDirectory() as td:
        conn = init_database(os.path.join(td, 't.db'))
        audit_log(conn, 'general', 'backup dir permission check', 'result')

        new_dir = os.path.join(td, 'fresh-backups')
        path = backup_database(conn, out_dir=new_dir)
        mode = stat.S_IMODE(os.stat(new_dir).st_mode)
        assert mode == 0o700, oct(mode)
        fmode = stat.S_IMODE(os.stat(path).st_mode)
        assert fmode == 0o600, oct(fmode)

        loose_dir = os.path.join(td, 'loose-backups')
        os.makedirs(loose_dir)
        os.chmod(loose_dir, 0o755)
        path = backup_database(conn, out_dir=loose_dir)
        mode = stat.S_IMODE(os.stat(loose_dir).st_mode)
        assert mode == 0o700, oct(mode)
        fmode = stat.S_IMODE(os.stat(path).st_mode)
        assert fmode == 0o600, oct(fmode)
        conn.close()
""" + FOOTER,

    "rotation_order": HEADER + """
def test():
    import os, tempfile, time
    from pathlib import Path
    from guardian_ai.db import (audit_log, backup_database, export_audit,
                                init_database)

    def seed_rotation_files(directory, prefix, extension):
        directory.mkdir()
        base_ns = time.time_ns() - 120 * 1_000_000_000
        for i in range(12):
            suffix = '' if i == 0 else f'_{i + 1}'
            path = directory / f'{prefix}{suffix}{extension}'
            path.write_text('placeholder', encoding='utf-8')
            stamp = base_ns + i * 1_000_000_000
            os.utime(path, ns=(stamp, stamp))

    def expected_names(prefix, extension, new_name):
        return {new_name} | {
            f'{prefix}_{i}{extension}' for i in range(4, 13)
        }

    with tempfile.TemporaryDirectory() as td:
        conn = init_database(os.path.join(td, 't.db'))
        audit_log(conn, 'general', 'rotation order check', 'result')

        export_dir = Path(td) / 'exports'
        export_prefix = 'audit_export_20240101_000000'
        seed_rotation_files(export_dir, export_prefix, '.enc')
        new_export = Path(export_audit(conn, out_dir=str(export_dir)))
        export_names = {p.name for p in export_dir.glob('audit_export_*.enc')}
        assert len(export_names) == 10
        assert export_names == expected_names(export_prefix, '.enc',
                                              new_export.name)

        backup_dir = Path(td) / 'backups'
        backup_prefix = 'audit-20240101-000000'
        seed_rotation_files(backup_dir, backup_prefix, '.db')
        new_backup = Path(backup_database(conn, out_dir=str(backup_dir)))
        backup_names = {p.name for p in backup_dir.glob('audit-*.db')}
        assert len(backup_names) == 10
        assert backup_names == expected_names(backup_prefix, '.db',
                                              new_backup.name)
        conn.close()
""" + FOOTER,

    "rotation_prune": HEADER + """
def test():
    import os, tempfile, time
    from pathlib import Path
    from guardian_ai.db import (audit_log, backup_database, export_audit,
                                init_database)

    def seed_rotation_files(directory, prefix, extension, obstruction):
        directory.mkdir()
        base_ns = time.time_ns() - 120 * 1_000_000_000
        for i in range(11):
            suffix = '' if i == 0 else f'_{i + 1}'
            path = directory / f'{prefix}{suffix}{extension}'
            path.write_text('placeholder', encoding='utf-8')
            stamp = base_ns + i * 1_000_000_000
            os.utime(path, ns=(stamp, stamp))
        blocker = directory / obstruction
        blocker.mkdir()
        old_stamp = base_ns - 1_000_000_000
        os.utime(blocker, ns=(old_stamp, old_stamp))

    def expected_names(prefix, extension, new_name):
        return {new_name} | {
            f'{prefix}_{i}{extension}' for i in range(3, 12)
        }

    def assert_rotation(directory, pattern, obstruction, expected):
        names = {p.name for p in directory.glob(pattern) if p.is_file()}
        assert len(names) == 10
        assert names == expected
        assert (directory / obstruction).is_dir()

    with tempfile.TemporaryDirectory() as td:
        conn = init_database(os.path.join(td, 't.db'))
        audit_log(conn, 'general', 'rotation prune check', 'result')

        export_dir = Path(td) / 'exports'
        export_prefix = 'audit_export_20240101_000000'
        export_blocker = 'audit_export_20230101_000000.enc'
        seed_rotation_files(export_dir, export_prefix, '.enc', export_blocker)
        new_export = Path(export_audit(conn, out_dir=str(export_dir)))
        assert_rotation(
            export_dir, 'audit_export_*.enc', export_blocker,
            expected_names(export_prefix, '.enc', new_export.name))

        backup_dir = Path(td) / 'backups'
        backup_prefix = 'audit-20240101-000000'
        backup_blocker = 'audit-20230101-000000.db'
        seed_rotation_files(backup_dir, backup_prefix, '.db', backup_blocker)
        new_backup = Path(backup_database(conn, out_dir=str(backup_dir)))
        assert_rotation(
            backup_dir, 'audit-*.db', backup_blocker,
            expected_names(backup_prefix, '.db', new_backup.name))
        conn.close()
""" + FOOTER,

    "db_perm": HEADER + """
def test():
    import os, tempfile
    from guardian_ai.db import init_database, audit_log
    with tempfile.TemporaryDirectory() as td:
        db_path = os.path.join(td, 't.db')
        conn = init_database(db_path)
        audit_log(conn, 'general', 'db permission check', 'result')
        if os.name != 'nt':
            mode = os.stat(db_path).st_mode & 0o777
            assert mode == 0o600, oct(mode)
        conn.close()

        if os.name != 'nt':
            os.chmod(db_path, 0o644)
            conn = init_database(db_path)
            mode = os.stat(db_path).st_mode & 0o777
            assert mode == 0o600, oct(mode)
            conn.close()
""" + FOOTER,

    "compliance": HEADER + """
def test():
    from guardian_ai.compliance import check_compliance, audit_integrity
    from guardian_ai.db import init_database
    init_database()
    assert audit_integrity()['ok'] is True
    out = check_compliance({'request': 'normal business request'})
    assert out['status'] in ('pass', 'warn')
    warn = check_compliance({'request': 'token sk-' + 'A' * 20})
    assert warn['checks']['sensitive_data']['status'] == 'found'
    assert warn['status'] == 'warn'
""" + FOOTER,

    "main": HEADER + """
def test():
    # importing main.py must not explode - a syntax error in the CLI
    # entry point would break every command but the generated tests
    # (which import guardian_ai.*) would never notice.
    import importlib, main
    importlib.reload(main)

    # `history` is a command, not a request to classify/audit. The bare
    # documented form must take the same read-only path as `history N`.
    import json, os, sqlite3, subprocess, tempfile
    src_dir = os.path.abspath(os.path.join(
        os.path.dirname(os.path.abspath(__file__)), '..'))
    main_py = os.path.join(src_dir, 'main.py')
    with tempfile.TemporaryDirectory() as td:
        env = os.environ.copy()
        env['GUARDIANAI_DATA_DIR'] = td
        env['GUARDIANAI_NO_NETWORK'] = '1'
        cp = subprocess.run([sys.executable, main_py, 'history'],
                            capture_output=True, text=True, timeout=30,
                            env=env)
        assert cp.returncode == 0, cp.stderr
        assert '(no audit entries)' in cp.stdout, cp.stdout
        conn = sqlite3.connect(os.path.join(td, 'shield_ai.db'))
        count = conn.execute('SELECT COUNT(*) FROM audit_logs').fetchone()[0]
        conn.close()
        assert count == 0, count

        for args in (['history', 'abc'], ['history', '0'],
                     ['history', '-2']):
            cp = subprocess.run([sys.executable, main_py] + args,
                                capture_output=True, text=True, timeout=30,
                                env=env)
            assert cp.returncode == 0, (args, cp.stderr)
            assert 'positive integer' in cp.stdout, (args, cp.stdout)
        cp = subprocess.run(
            [sys.executable, main_py, 'history', '--json', 'abc'],
            capture_output=True, text=True, timeout=30, env=env)
        assert cp.returncode == 0, cp.stderr
        payload = json.loads(cp.stdout)
        assert 'error' in payload and 'entries' not in payload, payload

        huge = '99999999999999999999999999999'
        cp = subprocess.run([sys.executable, main_py, 'history', huge],
                            capture_output=True, text=True, timeout=30,
                            env=env)
        assert cp.returncode == 0, (cp.returncode, cp.stdout, cp.stderr)
        assert '(no audit entries)' in cp.stdout, cp.stdout

        seed = subprocess.run(
            [sys.executable, main_py, 'patrol regression history request'],
            capture_output=True, text=True, timeout=30, env=env)
        assert seed.returncode == 0, (seed.returncode, seed.stderr)
        cp = subprocess.run([sys.executable, main_py, 'history', huge],
                            capture_output=True, text=True, timeout=30,
                            env=env)
        assert cp.returncode == 0, (cp.returncode, cp.stdout, cp.stderr)
        assert 'patrol regression history request' in cp.stdout, cp.stdout
""" + FOOTER,

    "config": HEADER + """
def test():
    # env before importing main - config resolution must use this
    # isolated data dir, never the developer's real one.
    import importlib, json, tempfile
    td = tempfile.mkdtemp()
    os.environ['GUARDIANAI_DATA_DIR'] = td
    import main
    importlib.reload(main)

    # A corrupt config.json is evidence, not defaults: _write_config
    # must refuse rather than overwrite it (overwriting would clear the
    # read_config error that keeps outbound calls fail-closed).
    corrupt = b'{not json'
    cfg_path = os.path.join(td, 'config.json')
    backup_path = os.path.join(td, 'config.json.backup')
    with open(cfg_path, 'wb') as f:
        f.write(corrupt)
    try:
        main._write_config(lang='ja')
        assert False, 'expected ValueError on corrupt config'
    except ValueError as e:
        assert 'unreadable' in str(e)
    with open(cfg_path, 'rb') as f:
        assert f.read() == corrupt
    assert not os.path.exists(backup_path)

    # A valid config is merged in place - no backup means no spurious
    # evidence-loss artifact when nothing was corrupt.
    td2 = tempfile.mkdtemp()
    os.environ['GUARDIANAI_DATA_DIR'] = td2
    cfg_path2 = os.path.join(td2, 'config.json')
    backup_path2 = os.path.join(td2, 'config.json.backup')
    with open(cfg_path2, 'w', encoding='utf-8') as f:
        f.write('{"no_network": "on"}')
    main._write_config(lang='en')
    with open(cfg_path2, encoding='utf-8') as f:
        cfg2 = json.load(f)
    assert cfg2['no_network'] == 'on'
    assert cfg2['lang'] == 'en'
    assert not os.path.exists(backup_path2)
""" + FOOTER,

    "config_perm": HEADER + """
def test():
    import importlib, json, stat, tempfile
    td = tempfile.mkdtemp()
    os.environ['GUARDIANAI_DATA_DIR'] = td
    import main
    importlib.reload(main)

    cfg_path = os.path.join(td, 'config.json')
    backup_path = os.path.join(td, 'config.json.backup')
    with open(cfg_path, 'wb') as f:
        f.write(b'{not json')
    if os.name != 'nt':
        os.chmod(cfg_path, 0o644)
    # refused writes leave the corrupt file and its mode untouched
    try:
        main._write_config(lang='ja')
        assert False, 'expected ValueError on corrupt config'
    except ValueError:
        pass
    with open(cfg_path, 'rb') as f:
        assert f.read() == b'{not json'
    assert not os.path.exists(backup_path)
    if os.name != 'nt':
        assert stat.S_IMODE(os.stat(cfg_path).st_mode) == 0o644

        # a valid file is still written and tightened to 0600
        with open(cfg_path, 'w', encoding='utf-8') as f:
            f.write('{"lang": "ja"}')
        os.chmod(cfg_path, 0o644)
        main._write_config(lang='en')
        with open(cfg_path, encoding='utf-8') as f:
            assert json.load(f)['lang'] == 'en'
        assert stat.S_IMODE(os.stat(cfg_path).st_mode) == 0o600
""" + FOOTER,

    "config_corrupt_fail_closed": HEADER + """
def test():
    # A corrupted persisted config is not 'no preference set': the
    # air-gap bit may have been lost, so outbound commands must fail
    # closed and the config surface must report the corruption.
    import json, subprocess, sys, tempfile
    from pathlib import Path

    root = Path(__file__).resolve().parents[2]
    main_py = root / 'src' / 'main.py'
    for payload in ('{not json', '[]', '{"no_network": []}',
                    '{"lang": "fr"}'):
        with tempfile.TemporaryDirectory() as td:
            Path(td, 'config.json').write_text(payload, encoding='utf-8')
            env = os.environ.copy()
            env['GUARDIANAI_DATA_DIR'] = td
            env.pop('GUARDIANAI_NO_NETWORK', None)
            env.pop('SHIELDAI_NO_NETWORK', None)
            for args in (('update', '--json'), ('report', '--json')):
                p = subprocess.run(
                    [sys.executable, str(main_py), *args], cwd=root,
                    env=env, capture_output=True, text=True, timeout=30)
                assert p.returncode == 0, p.stderr
                body = json.loads(p.stdout)
                assert 'error' in body, body
                assert 'config.json' in body['error'], body
            p = subprocess.run(
                [sys.executable, str(main_py), 'config', '--json'],
                cwd=root, env=env, capture_output=True, text=True,
                timeout=30)
            assert p.returncode == 0, p.stderr
            body = json.loads(p.stdout)
            assert 'error' in body, body
            assert 'config' in body, body

    # A valid air-gap preference still blocks outbound commands.
    with tempfile.TemporaryDirectory() as td:
        Path(td, 'config.json').write_text(
            '{"no_network": "on"}', encoding='utf-8')
        env = os.environ.copy()
        env['GUARDIANAI_DATA_DIR'] = td
        env.pop('GUARDIANAI_NO_NETWORK', None)
        p = subprocess.run(
            [sys.executable, str(main_py), 'update', '--json'],
            cwd=root, env=env, capture_output=True, text=True, timeout=30)
        body = json.loads(p.stdout)
        assert body['error'] == 'outbound calls disabled (no_network)'
        for args in (('config', 'no_network', 'yes'),
                     ('config', 'lang', 'fr')):
            p = subprocess.run(
                [sys.executable, str(main_py), *args], cwd=root,
                env=env, capture_output=True, text=True, timeout=30)
            assert p.returncode == 0, p.stderr
            assert p.stdout.startswith('usage:'), p.stdout
            assert json.loads(Path(td, 'config.json').read_text(
                encoding='utf-8')) == {'no_network': 'on'}
""" + FOOTER,

    "config_write_fail_closed": HEADER + """
def test():
    # Regression: 'config lang ja' used to swallow the read error and
    # rewrite config.json as {'lang': 'ja'}, erasing the corruption state
    # that keeps outbound calls fail-closed. Writes must refuse instead.
    import json, subprocess, sys, tempfile
    from pathlib import Path

    root = Path(__file__).resolve().parents[2]
    main_py = root / 'src' / 'main.py'
    for payload in ('{not json', '[]', '{"no_network": []}',
                    '{"lang": "fr"}'):
        with tempfile.TemporaryDirectory() as td:
            cfg_path = Path(td, 'config.json')
            cfg_path.write_text(payload, encoding='utf-8')
            before = cfg_path.read_bytes()
            env = os.environ.copy()
            env['GUARDIANAI_DATA_DIR'] = td
            env.pop('GUARDIANAI_NO_NETWORK', None)
            env.pop('SHIELDAI_NO_NETWORK', None)
            p = subprocess.run(
                [sys.executable, str(main_py), 'config', 'lang', 'ja'],
                cwd=root, env=env, capture_output=True, text=True,
                timeout=30)
            assert p.returncode == 0, p.stderr
            assert 'saved' not in p.stdout, p.stdout
            assert 'unreadable' in p.stdout, p.stdout
            assert cfg_path.read_bytes() == before
            assert not Path(td, 'config.json.backup').exists()
            # fail-closed must still hold after the refused write
            p = subprocess.run(
                [sys.executable, str(main_py), 'update', '--json'],
                cwd=root, env=env, capture_output=True, text=True,
                timeout=30)
            body = json.loads(p.stdout)
            assert 'config.json' in body.get('error', ''), body
""" + FOOTER,

    "kms": HEADER + """
def test():
    import tempfile
    from pathlib import Path
    names = ('GUARDIANAI_KEY_AUDIT_CHAIN', 'SHIELDAI_KEY_AUDIT_CHAIN',
             'GUARDIANAI_KEY', 'SHIELDAI_KEY', 'GUARDIANAI_DATA_DIR')
    saved = {k: os.environ.pop(k, None) for k in names}
    try:
        from guardian_ai import kms

        with tempfile.TemporaryDirectory() as td:
            os.environ['GUARDIANAI_DATA_DIR'] = td
            key_dir = Path(td) / '.shield_keys'
            key_dir.mkdir()
            key_path = key_dir / 'audit_chain.key'
            backup_path = key_dir / 'audit_chain.key.backup'
            corrupt = b'corrupt key material'
            key_path.write_bytes(corrupt)
            key = kms.get_key('audit_chain')
            assert len(key) == 32
            assert backup_path.read_bytes() == corrupt
            blob = key_path.read_bytes()
            if os.name == 'nt':
                assert kms._dpapi(blob, protect=False) == key
            else:
                assert len(blob) == 32
                assert blob == key
            assert kms.get_key('audit_chain') == key

        with tempfile.TemporaryDirectory() as td:
            os.environ['GUARDIANAI_DATA_DIR'] = td
            key_dir = Path(td) / '.shield_keys'
            key_path = key_dir / 'audit_chain.key'
            backup_path = key_dir / 'audit_chain.key.backup'
            valid = b'V' * 32
            if os.name == 'nt':
                kms._write_key_file(key_path, valid)
            else:
                key_dir.mkdir()
                key_path.write_bytes(valid)
            assert kms.get_key('audit_chain') == valid
            assert not backup_path.exists()
    finally:
        os.environ.pop('GUARDIANAI_DATA_DIR', None)
        for k, v in saved.items():
            if v is not None:
                os.environ[k] = v
""" + FOOTER,

    "key_dir_perm": HEADER + """
import stat, tempfile
from pathlib import Path
def test():
    if os.name == 'nt':
        return
    keys = ('GUARDIANAI_DATA_DIR', 'SHIELDAI_DATA_DIR')
    saved = {k: os.environ.pop(k, None) for k in keys}
    try:
        from guardian_ai import kms
        with tempfile.TemporaryDirectory() as td:
            os.environ['GUARDIANAI_DATA_DIR'] = td
            key_dir = Path(td) / '.shield_keys'
            key_path = key_dir / 'svc.key'
            kms._write_key_file(key_path, b'A' * 32)
            mode = stat.S_IMODE(key_dir.stat().st_mode)
            assert mode == 0o700, oct(mode)
            mode = stat.S_IMODE(key_path.stat().st_mode)
            assert mode == 0o600, oct(mode)

            os.chmod(key_dir, 0o755)
            kms._write_key_file(key_path, b'B' * 32)
            mode = stat.S_IMODE(key_dir.stat().st_mode)
            assert mode == 0o700, oct(mode)
            mode = stat.S_IMODE(key_path.stat().st_mode)
            assert mode == 0o600, oct(mode)
    finally:
        os.environ.pop('GUARDIANAI_DATA_DIR', None)
        for k, v in saved.items():
            if v is not None:
                os.environ[k] = v
""" + FOOTER,

    "webui_error_log": HEADER + """
def test():
    import tempfile
    from pathlib import Path
    saved = os.environ.get('GUARDIANAI_DATA_DIR')
    try:
        with tempfile.TemporaryDirectory() as td:
            os.environ['GUARDIANAI_DATA_DIR'] = td
            from guardian_ai.webui import _log_error
            log = Path(td) / 'webui-errors.log'
            log.write_bytes(b'old entry' + bytes([10, 0xff, 0xfe, 10]))
            _log_error('first new error')
            text = log.read_text(encoding='utf-8')
            assert 'first new error' in text
            _log_error('second new error')
            text = log.read_text(encoding='utf-8')
            assert 'first new error' in text
            assert 'second new error' in text
    finally:
        if saved is None:
            os.environ.pop('GUARDIANAI_DATA_DIR', None)
        else:
            os.environ['GUARDIANAI_DATA_DIR'] = saved
""" + FOOTER,

    "crash_log": HEADER + """
def test():
    import tempfile
    from pathlib import Path
    with tempfile.TemporaryDirectory() as td:
        crash = Path(td) / 'crash.log'
        crash.write_bytes(b'original failure' + bytes([10, 0xff, 0xfe, 10])
                          + b'final traceback line' + bytes([10]))
        diag_text = crash.read_text(encoding='utf-8', errors='replace')[-2000:]
        report_text = crash.read_text(encoding='utf-8', errors='replace')[-1500:]
        for text in (diag_text, report_text):
            assert chr(0xfffd) in text
            assert text.rstrip().endswith('final traceback line')
    main_py = Path(__file__).resolve().parents[1] / 'main.py'
    src = main_py.read_text(encoding='utf-8')
    assert 'encoding="utf-8", errors="replace")[-2000:]' in src
    assert 'encoding="utf-8", errors="replace")[-1500:]' in src
""" + FOOTER,

    "crash_backup": HEADER + """
def test():
    import tempfile
    from pathlib import Path
    import main as cli_main
    with tempfile.TemporaryDirectory() as td:
        crash = Path(td) / 'crash.log'
        backup = crash.with_name(crash.name + '.backup')

        assert cli_main._preserve_previous_crash(crash) is False
        assert not backup.exists()

        crash.write_bytes(b'')
        assert cli_main._preserve_previous_crash(crash) is False
        assert not backup.exists()

        original = (b'first traceback' + bytes([10, 0, 0xff, 0xfe, 10])
                    + b'final line' + bytes([10]))
        crash.write_bytes(original)
        assert cli_main._preserve_previous_crash(crash) is True
        assert backup.read_bytes() == original
        assert crash.read_bytes() == original

        second = b'second traceback\\n'
        crash.write_bytes(second)
        assert cli_main._preserve_previous_crash(crash) is True
        assert backup.read_bytes() == second
""" + FOOTER,

    "crash_perm": HEADER + """
def test():
    import os, tempfile
    from pathlib import Path
    import main as cli_main
    with tempfile.TemporaryDirectory() as td:
        crash = Path(td) / 'crash.log'
        text = 'traceback with user data\\nfinal line\\n'
        cli_main._write_crash_log(crash, text)
        assert crash.read_text(encoding='utf-8') == text
        if os.name != 'nt':
            mode = os.stat(crash).st_mode & 0o777
            assert mode == 0o600, oct(mode)

        if os.name != 'nt':
            os.chmod(crash, 0o644)
            rewritten = 'replacement traceback\\n'
            cli_main._write_crash_log(crash, rewritten)
            assert crash.read_text(encoding='utf-8') == rewritten
            mode = os.stat(crash).st_mode & 0o777
            assert mode == 0o600, oct(mode)

        original = (b'first traceback' + bytes([10, 0, 0xff, 0xfe, 10])
                    + b'final line' + bytes([10]))
        crash.write_bytes(original)
        backup = crash.with_name(crash.name + '.backup')
        assert cli_main._preserve_previous_crash(crash) is True
        assert backup.read_bytes() == original
        if os.name != 'nt':
            mode = os.stat(backup).st_mode & 0o777
            assert mode == 0o600, oct(mode)
""" + FOOTER,

    "webui": HEADER + """
import json, http.client, tempfile, threading, urllib.request, os
def test():
    # env before imports so DB_PATH resolves to the temp dir
    os.environ.pop('GUARDIANAI_NO_NETWORK', None)
    os.environ.pop('SHIELDAI_NO_NETWORK', None)
    td = tempfile.mkdtemp()
    os.environ['GUARDIANAI_DATA_DIR'] = td
    from guardian_ai.webui import serve
    # start on an ephemeral port (port 0 -> OS assigns)
    from http.server import ThreadingHTTPServer
    import guardian_ai.webui as w
    srv = ThreadingHTTPServer(('127.0.0.1', 0), w._Handler)
    srv.router = __import__('guardian_ai.router', fromlist=['Router']).Router()
    srv.executor = __import__('guardian_ai.executor', fromlist=['Executor']).Executor()
    srv.token = 'test-tok'
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True); t.start()
    base = f'http://127.0.0.1:{port}'
    def get(p, tok='test-tok'):
        req = urllib.request.Request(base + p, headers={'X-Token': tok})
        return json.loads(urllib.request.urlopen(req, timeout=10).read())  # nosec B310 - localhost test server
    # the session token gates every /api/ endpoint - without it a local
    # process could read or pollute the audit trail
    try:
        get('/api/status', tok='')
        assert False, 'no-token request must 401'
    except urllib.error.HTTPError as e:
        assert e.code == 401
    try:
        get('/api/status', tok='wrong')
        assert False, 'wrong-token request must 401'
    except urllib.error.HTTPError as e:
        assert e.code == 401
    from pathlib import Path

    def post_update():
        c = http.client.HTTPConnection('127.0.0.1', port, timeout=10)
        c.request('POST', '/api/update', body=b'{}',
                  headers={'X-Token': 'test-tok',
                           'Content-Type': 'application/json'})
        response = c.getresponse()
        payload = json.loads(response.read())
        c.close()
        return response.status, payload

    def post_report():
        c = http.client.HTTPConnection('127.0.0.1', port, timeout=10)
        c.request('POST', '/api/report', body=b'{}',
                  headers={'X-Token': 'test-tok',
                           'Content-Type': 'application/json'})
        response = c.getresponse()
        payload = json.loads(response.read())
        c.close()
        return response.status, payload

    outbound_calls = []
    real_urlopen = urllib.request.urlopen
    def forbidden_outbound(req, timeout=0):
        outbound_calls.append(req.full_url)
        raise AssertionError('blocked update must not call outbound')
    urllib.request.urlopen = forbidden_outbound
    try:
        Path(td, 'config.json').write_text('{not json', encoding='utf-8')
        status, err = post_update()
        assert status == 403, (status, err)
        assert 'config.json' in err['error'], err
        status, err = post_report()
        assert status == 403, (status, err)
        assert 'config.json' in err['error'], err
        assert 'issue_url' not in err, err

        Path(td, 'config.json').write_text(
            '{"no_network": "on"}', encoding='utf-8')
        status, err = post_update()
        assert status == 403, (status, err)
        assert err['error'] == 'outbound calls disabled (no_network)', err
        status, err = post_report()
        assert status == 403, (status, err)
        assert err['error'] == 'outbound calls disabled (no_network)', err
        assert 'issue_url' not in err, err

        Path(td, 'config.json').write_text(
            '{"no_network": "off"}', encoding='utf-8')
        os.environ['GUARDIANAI_NO_NETWORK'] = '1'
        status, err = post_update()
        assert status == 403, (status, err)
        assert err['error'] == 'outbound calls disabled (no_network)', err
        status, err = post_report()
        assert status == 403, (status, err)
        assert err['error'] == 'outbound calls disabled (no_network)', err
        assert 'issue_url' not in err, err

        os.environ.pop('GUARDIANAI_NO_NETWORK', None)
        status, report = post_report()
        assert status == 200, (status, report)
        assert report == {
            'issue_url': 'https://github.com/shizukutanaka/'
                         'GuardianAI/issues/new'}, report
        assert outbound_calls == [], outbound_calls
    finally:
        os.environ.pop('GUARDIANAI_NO_NETWORK', None)
        urllib.request.urlopen = real_urlopen
    assert "fetch('/api/report'" in w._HTML
    assert 'window.open(r.issue_url' in w._HTML
    assert ('https://github.com/shizukutanaka/GuardianAI/issues/new'
            not in w._HTML)
    s = get('/api/status')
    assert 'audit_entries' in s and 'chain' in s
    assert get('/api/verify')['ok'] is True
    assert isinstance(get('/api/history?n=5'), list)
    for bad in ('/api/history?n=abc', '/api/history?n=0',
                '/api/history?n=-1', '/api/history?n=201'):
        try:
            get(bad)
            assert False, f'{bad} must be rejected'
        except urllib.error.HTTPError as e:
            assert e.code == 400, (bad, e.code)
    assert isinstance(get('/api/tasks'), list)
    req = urllib.request.Request(base + '/api/request',
        data=json.dumps({'text':'server ERROR check'}).encode(),
        headers={'Content-Type':'application/json',
                 'X-Token':'test-tok'}, method='POST')
    r = json.loads(urllib.request.urlopen(req, timeout=30).read())  # nosec B310 - localhost test server
    assert r['agent'] == 'it' and 'entry_id' in r
    srv.shutdown()
""" + FOOTER,

    "webui_body_shape": HEADER + """
import json, os, socket, tempfile, threading
def test():
    td = tempfile.mkdtemp()
    os.environ['GUARDIANAI_DATA_DIR'] = td
    from http.server import ThreadingHTTPServer
    import guardian_ai.webui as w
    srv = ThreadingHTTPServer(('127.0.0.1', 0), w._Handler)
    srv.router = __import__('guardian_ai.router', fromlist=['Router']).Router()
    srv.executor = __import__('guardian_ai.executor', fromlist=['Executor']).Executor()
    srv.token = 'test-tok'
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True); t.start()
    def raw_post(path, body=b'', length=None, origin=None):
        if length is None:
            length = str(len(body))
        origin_line = (f'Origin: {origin}\\r\\n'
                       if origin is not None else '')
        head = (f'POST {path} HTTP/1.1\\r\\n'
                f'Host: 127.0.0.1:{port}\\r\\n'
                'X-Token: test-tok\\r\\n'
                'Content-Type: application/json\\r\\n'
                f'Content-Length: {length}\\r\\n'
                f'{origin_line}'
                '\\r\\n').encode('ascii')
        with socket.create_connection(('127.0.0.1', port), timeout=5) as sock:
            sock.settimeout(5)
            sock.sendall(head + body)
            chunks = []
            while True:
                try:
                    chunk = sock.recv(4096)
                except socket.timeout:
                    raise AssertionError('server did not respond')
                if not chunk:
                    break
                chunks.append(chunk)
        raw = b''.join(chunks)
        assert raw, 'server closed the connection without a response'
        return int(raw.split(b' ', 2)[1]), raw
    try:
        # a non-numeric or negative Content-Length is a client error with
        # a response - never an exception outside the handler or a silent close
        assert raw_post('/api/request', length='abc')[0] == 400
        assert raw_post('/api/request', length='-5')[0] == 400
        # syntactically valid JSON is not automatically a valid API object
        for body in (b'42', b'[1,2]', b'"x"', b'null'):
            code, raw = raw_post('/api/request', body)
            assert code == 400, (body, code, raw[:200])
            assert b'request body must be a JSON object' in raw
        # JSON values of the wrong type are not strings to coerce with
        # str(): processing their Python repr would audit a request the
        # caller never submitted.
        for value in (42, True, None, [], {'x': 1}):
            body = json.dumps({'text': value}).encode()
            code, raw = raw_post('/api/request', body)
            assert code == 400, (value, code, raw[:200])
            assert b'text must be a non-empty string' in raw
        for value in (42, True, None, [], {'x': 1}, ''):
            body = json.dumps({'path': value}).encode()
            code, raw = raw_post('/api/decrypt', body)
            assert code == 400, (value, code, raw[:200])
            assert b'path must be a non-empty string' in raw
        # Browser Origins are authorities, not string prefixes: a suffix,
        # userinfo, or a longer loopback-looking IP is a foreign host even
        # when the header starts with the exact legitimate origin text.
        body = json.dumps({'text': 'server ERROR check'}).encode()
        for origin in ('http://127.0.0.1:8765', 'http://localhost:8765'):
            code, raw = raw_post('/api/request', body, origin=origin)
            assert code == 200, (origin, code, raw[:200])
        for origin in ('http://127.0.0.1.evil.example',
                       'http://localhost.evil.example',
                       'http://127.0.0.1@evil.example',
                       'http://user@127.0.0.1:8765',
                       'http://127.0.0.10:8765',
                       'https://127.0.0.1:8765',
                       'http://evil.example'):
            code, raw = raw_post('/api/request', body, origin=origin)
            assert code == 403, (origin, code, raw[:200])
            assert b'foreign origin' in raw, (origin, raw[:200])
        # the normal object shape keeps working end-to-end
        assert raw_post('/api/request', body)[0] == 200
    finally:
        srv.shutdown()
        srv.server_close()
""" + FOOTER,

    "webui_decrypt_key_mismatch": HEADER + """
import json, subprocess, tempfile, threading, urllib.request, urllib.error
def test():
    names = ('GUARDIANAI_KEY_SHIELDAI', 'SHIELDAI_KEY_SHIELDAI',
             'GUARDIANAI_KEY_AUDIT_CHAIN', 'SHIELDAI_KEY_AUDIT_CHAIN',
             'GUARDIANAI_KEY', 'SHIELDAI_KEY', 'GUARDIANAI_DATA_DIR')
    saved = {k: os.environ.pop(k, None) for k in names}
    srv = None
    try:
        with tempfile.TemporaryDirectory() as root:
            env_a = os.path.join(root, 'env-a')
            env_b = os.path.join(root, 'env-b')
            os.makedirs(env_a)
            os.makedirs(env_b)
            os.environ['GUARDIANAI_DATA_DIR'] = env_a
            from guardian_ai.db import init_database, audit_log, export_audit
            conn = init_database(os.path.join(env_a, 'source.db'))
            audit_log(conn, 'general', 'export probe', 'export result')
            export_path = export_audit(conn, out_dir=root)
            conn.close()

            os.environ['GUARDIANAI_DATA_DIR'] = env_b
            missing_key = os.path.join(env_b, '.shield_keys', 'shieldai.key')
            assert not os.path.exists(missing_key)

            from http.server import ThreadingHTTPServer
            import guardian_ai.webui as w
            srv = ThreadingHTTPServer(('127.0.0.1', 0), w._Handler)
            srv.token = 'test-tok'
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            body = json.dumps({'path': export_path}).encode()
            req = urllib.request.Request(
                f'http://127.0.0.1:{port}/api/decrypt', data=body,
                headers={'Content-Type': 'application/json',
                         'X-Token': 'test-tok'}, method='POST')
            try:
                with urllib.request.urlopen(req, timeout=10) as resp:  # nosec B310 - localhost test server
                    status = resp.status
                    payload = json.loads(resp.read())
            except urllib.error.HTTPError as e:
                raise AssertionError(
                    f'key-mismatch decrypt returned HTTP {e.code}: {e.read()!r}')
            assert status == 200, status
            assert payload['ok'] is False, payload
            assert 'key missing/different' in payload['reason'], payload
            assert 'error' not in payload, payload

            src_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')
            cli = subprocess.run(
                [sys.executable, os.path.join(src_dir, 'main.py'),
                 'decrypt', '--json', export_path],
                capture_output=True, text=True, timeout=30,
                env=os.environ.copy())
            assert cli.returncode == 0, cli.stderr
            cli_payload = json.loads(cli.stdout)
            assert cli_payload['ok'] is False, cli_payload
            assert 'key missing/different' in cli_payload['reason'], cli_payload
            assert 'error' not in cli_payload, cli_payload
    finally:
        if srv is not None:
            srv.shutdown()
            srv.server_close()
        os.environ.pop('GUARDIANAI_DATA_DIR', None)
        for k, v in saved.items():
            if v is not None:
                os.environ[k] = v
""" + FOOTER,

    "decrypt_nondict_payload": HEADER + """
import json, subprocess, tempfile, threading, urllib.error, urllib.request
def test():
    names = ('GUARDIANAI_KEY_SHIELDAI', 'SHIELDAI_KEY_SHIELDAI',
             'GUARDIANAI_KEY_AUDIT_CHAIN', 'SHIELDAI_KEY_AUDIT_CHAIN',
             'GUARDIANAI_KEY', 'SHIELDAI_KEY', 'GUARDIANAI_DATA_DIR')
    saved = {k: os.environ.pop(k, None) for k in names}
    srv = None
    try:
        with tempfile.TemporaryDirectory() as root:
            data_home = os.path.join(root, 'data')
            os.makedirs(data_home)
            os.environ['GUARDIANAI_DATA_DIR'] = data_home
            from guardian_ai.encryption import Encryption
            enc = Encryption()

            def encrypted_file(name, raw):
                path = os.path.join(root, name + '.enc')
                with open(path, 'w', encoding='utf-8') as f:
                    f.write(enc.encrypt(raw))
                return path

            probes = {
                'list': json.dumps([1, 2, 3]),
                'string': json.dumps('payload text'),
                'number': '123',
                'null': 'null',
                'chain_state_string': json.dumps(
                    {'entries': [], 'chain_state': 'forged'}),
                'chain_state_number': json.dumps(
                    {'entries': [], 'chain_state': 7}),
                'chain_state_bad_sig': json.dumps({
                    'entries': [],
                    'chain_state': {'row_count': 0, 'head': '',
                                    'state_hmac': 'bad'}}),
            }
            paths = {name: encrypted_file(name, raw)
                     for name, raw in probes.items()}

            src_dir = os.path.join(
                os.path.dirname(os.path.abspath(__file__)), '..')
            main_py = os.path.join(src_dir, 'main.py')

            def cli_decrypt_json(path):
                cli = subprocess.run(
                    [sys.executable, main_py, 'decrypt', '--json', path],
                    capture_output=True, text=True, timeout=30,
                    env=os.environ.copy())
                assert cli.returncode == 0, cli.stderr
                return json.loads(cli.stdout)

            for name in ('list', 'string', 'number', 'null'):
                payload = cli_decrypt_json(paths[name])
                assert payload['ok'] is False, (name, payload)
                assert payload['reason'] == (
                    'decrypted payload is not an export object'), (
                    name, payload)
                assert 'error' not in payload, (name, payload)

            plain = subprocess.run(
                [sys.executable, main_py, 'decrypt', paths['list']],
                capture_output=True, text=True, timeout=30,
                env=os.environ.copy())
            assert plain.returncode == 0, plain.stderr
            assert plain.stdout.strip() == probes['list'], plain.stdout
            assert 'decrypt failed' not in plain.stdout, plain.stdout

            for name in ('chain_state_string', 'chain_state_number',
                         'chain_state_bad_sig'):
                payload = cli_decrypt_json(paths[name])
                assert payload['ok'] is False, (name, payload)
                assert payload['reason'] == 'anchor signature invalid', (
                    name, payload)
                assert 'error' not in payload, (name, payload)

            from http.server import ThreadingHTTPServer
            import guardian_ai.webui as w
            srv = ThreadingHTTPServer(('127.0.0.1', 0), w._Handler)
            srv.token = 'test-tok'
            port = srv.server_address[1]
            thread = threading.Thread(target=srv.serve_forever, daemon=True)
            thread.start()

            def ui_decrypt(path):
                body = json.dumps({'path': path}).encode()
                req = urllib.request.Request(
                    f'http://127.0.0.1:{port}/api/decrypt', data=body,
                    headers={'Content-Type': 'application/json',
                             'X-Token': 'test-tok'}, method='POST')
                try:
                    with urllib.request.urlopen(req, timeout=10) as resp:  # nosec B310 - localhost test server
                        return resp.status, json.loads(resp.read())
                except urllib.error.HTTPError as e:
                    return e.code, json.loads(e.read())

            for name in ('list', 'string', 'number', 'null'):
                status, payload = ui_decrypt(paths[name])
                assert status == 200, (name, status, payload)
                assert payload['ok'] is True, (name, payload)
                assert payload['decrypted'] == probes[name][:2000], (
                    name, payload)
                assert payload['reason'] == (
                    'not an export object - raw payload returned'), (
                    name, payload)
                assert 'error' not in payload, (name, payload)

            for name in ('chain_state_string', 'chain_state_number',
                         'chain_state_bad_sig'):
                status, payload = ui_decrypt(paths[name])
                assert status == 200, (name, status, payload)
                assert payload['ok'] is False, (name, payload)
                assert payload['reason'] == 'anchor signature invalid', (
                    name, payload)
                assert 'error' not in payload, (name, payload)
    finally:
        if srv is not None:
            srv.shutdown()
            srv.server_close()
        os.environ.pop('GUARDIANAI_DATA_DIR', None)
        for k, v in saved.items():
            if v is not None:
                os.environ[k] = v
""" + FOOTER,

    "ui_url_perm": HEADER + """
def test():
    import stat, tempfile
    from pathlib import Path
    from guardian_ai.webui import _write_ui_url
    with tempfile.TemporaryDirectory() as td:
        url_file = Path(td) / 'ui_url.txt'
        url_file.write_text('stale', encoding='utf-8')
        if os.name != 'nt':
            os.chmod(url_file, 0o644)
        url = 'http://127.0.0.1:8765/?t=test-token&lang=ja'
        _write_ui_url(url_file, url)
        assert url_file.read_text(encoding='utf-8') == url
        if os.name != 'nt':
            assert stat.S_IMODE(url_file.stat().st_mode) == 0o600

    # ui_url.txt is persisted input on the second-launch path. The writer
    # only emits a loopback URL for the UI port; the reader must not turn
    # corrupted or replaced content into an arbitrary browser navigation.
    import socket
    import guardian_ai.webui as webui
    listener = socket.socket()
    listener.bind(('127.0.0.1', 0))
    listener.listen(1)
    port = listener.getsockname()[1]
    opened = []
    real_open = webui.webbrowser.open
    webui.webbrowser.open = opened.append
    old_data_dir = os.environ.get('GUARDIANAI_DATA_DIR')
    try:
        with tempfile.TemporaryDirectory() as td:
            os.environ['GUARDIANAI_DATA_DIR'] = td
            ui_file = Path(td) / 'ui_url.txt'
            good = f'http://127.0.0.1:{port}/?t=test-token&lang=ja'
            ui_file.write_text(good, encoding='utf-8')
            webui.serve(port=port, open_browser=True)
            assert opened == [good], opened

            opened.clear()
            ui_file.write_text('https://example.invalid/collect',
                               encoding='utf-8')
            webui.serve(port=port, open_browser=True)
            assert opened == [], opened
    finally:
        webui.webbrowser.open = real_open
        listener.close()
        if old_data_dir is None:
            os.environ.pop('GUARDIANAI_DATA_DIR', None)
        else:
            os.environ['GUARDIANAI_DATA_DIR'] = old_data_dir
""" + FOOTER,

    "webui_log_perm": HEADER + """
def test():
    import stat, tempfile
    from pathlib import Path
    from guardian_ai.webui import _log_error
    with tempfile.TemporaryDirectory() as td:
        os.environ['GUARDIANAI_DATA_DIR'] = td
        log = Path(td) / 'webui-errors.log'
        _log_error('webui log permission check')
        assert 'webui log permission check' in log.read_text(encoding='utf-8')
        if os.name != 'nt':
            assert stat.S_IMODE(log.stat().st_mode) == 0o600
            os.chmod(log, 0o644)
            _log_error('webui log permission rewrite')
            assert 'webui log permission rewrite' in log.read_text(encoding='utf-8')
            assert stat.S_IMODE(log.stat().st_mode) == 0o600
""" + FOOTER,

    "data_dir_perm": HEADER + """
import stat, tempfile
def test():
    import os
    from pathlib import Path
    from guardian_ai.paths import data_dir
    keys = ('GUARDIANAI_DATA_DIR', 'SHIELDAI_DATA_DIR')
    saved = {k: os.environ.pop(k, None) for k in keys}
    try:
        with tempfile.TemporaryDirectory() as td:
            # fresh dedicated dir created by data_dir() must be 0o700
            fresh = os.path.join(td, 'fresh-dir')
            os.environ['GUARDIANAI_DATA_DIR'] = fresh
            d = data_dir()
            assert d == Path(fresh) and d.is_dir()
            if os.name != 'nt':
                assert stat.S_IMODE(d.stat().st_mode) == 0o700, oct(stat.S_IMODE(d.stat().st_mode))

            # pre-existing loose dir must tighten to 0o700
            loose = os.path.join(td, 'loose-dir')
            os.mkdir(loose)
            if os.name != 'nt':
                os.chmod(loose, 0o755)
            os.environ['GUARDIANAI_DATA_DIR'] = loose
            d2 = data_dir()
            if os.name != 'nt':
                assert stat.S_IMODE(d2.stat().st_mode) == 0o700, oct(stat.S_IMODE(d2.stat().st_mode))

            # source-tree form (no override): package dir mode untouched
            os.environ.pop('GUARDIANAI_DATA_DIR', None)
            pkg = Path(__import__('guardian_ai.paths', fromlist=['x']).__file__).resolve().parent
            before = pkg.stat().st_mode
            d3 = data_dir()
            assert d3 == pkg
            assert pkg.stat().st_mode == before
    finally:
        os.environ.pop('GUARDIANAI_DATA_DIR', None)
        for k, v in saved.items():
            if v is not None:
                os.environ[k] = v
""" + FOOTER,

    "naming": HEADER + """
import os, sys, tempfile
from pathlib import Path
def test():
    from guardian_ai import paths, licensing
    saved = {k: os.environ.pop(k, None) for k in (
        'GUARDIANAI_DATA_DIR', 'SHIELDAI_DATA_DIR', 'LOCALAPPDATA')}
    try:
        a, b = tempfile.mkdtemp(), tempfile.mkdtemp()
        # pre-rename installs: the legacy env var alone still works
        os.environ['SHIELDAI_DATA_DIR'] = a
        assert paths.data_dir() == Path(a)
        # the new name wins when both are set
        os.environ['GUARDIANAI_DATA_DIR'] = b
        assert paths.data_dir() == Path(b)
        del os.environ['GUARDIANAI_DATA_DIR'], os.environ['SHIELDAI_DATA_DIR']
        # frozen exe: an existing ShieldAI dir is used in place (moving
        # it would orphan the keys); a fresh machine gets GuardianAI
        base = Path(tempfile.mkdtemp())
        os.environ['LOCALAPPDATA'] = str(base)
        sys.frozen = True
        try:
            assert paths.data_dir() == base / 'GuardianAI'
            base2 = Path(tempfile.mkdtemp())
            (base2 / 'ShieldAI').mkdir()
            os.environ['LOCALAPPDATA'] = str(base2)
            assert paths.data_dir() == base2 / 'ShieldAI'
        finally:
            del sys.frozen
    finally:
        for k, v in saved.items():
            os.environ.pop(k, None)
            if v is not None:
                os.environ[k] = v
    # licenses signed as ShieldAI stay valid; other products don't
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives import serialization
    import base64, json
    priv = Ed25519PrivateKey.generate()
    old = licensing.PUBLIC_KEY_B64
    licensing.PUBLIC_KEY_B64 = base64.b64encode(priv.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)).decode()
    try:
        def lic(product):
            body = {'product': product, 'licensee': 't', 'seats': 1,
                    'issued': '2026-01-01T00:00:00+00:00',
                    'expires': None, 'features': []}
            f = Path(tempfile.mkdtemp()) / 'x.license'
            f.write_text(json.dumps({'license': body, 'signature':
                base64.b64encode(priv.sign(licensing._canonical(body))).decode()}))
            return licensing.verify_license(f)['valid']
        assert lic('GuardianAI') and lic('ShieldAI') and not lic('Other')
    finally:
        licensing.PUBLIC_KEY_B64 = old
    # one name on the user-facing surface: no new ShieldAI strings in the
    # CLI, the dashboard or the README beyond the documented compat note
    root = Path(__file__).resolve().parents[2]
    for rel in ('src/main.py', 'src/guardian_ai/webui.py', 'README.md'):
        compat = False
        for n, line in enumerate((root / rel).read_text('utf-8').splitlines(), 1):
            if line.startswith('## '):
                compat = line == '## Renamed from ShieldAI'
            low = line.lower().replace('img.shields.io', '').replace('shield_ai.db', '')
            assert 'shield' not in low or compat, (rel, n, line)
""" + FOOTER,

    "mcp": HEADER + """
def test():
    # Real stdio round-trip: spawn the MCP server as a subprocess and
    # speak newline-delimited JSON-RPC to it, exactly as a client does.
    import json, os, subprocess, sys
    src = os.path.abspath(os.path.join(
        os.path.dirname(os.path.abspath(__file__)), '..'))
    env = dict(os.environ, PYTHONPATH=src)
    proc = subprocess.Popen(
        [sys.executable, '-m', 'guardian_ai.mcp_server'],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        text=True, encoding='utf-8', env=env)
    requests = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize",
         "params": {"protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {"name": "test", "version": "0"}}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
         "params": {"name": "classify_request",
                    "arguments": {"request": "契約書の法律リスク"}}},
        {"jsonrpc": "2.0", "id": 4, "method": "tools/call",
         "params": {"name": "scan_sensitive",
                    "arguments": {"text": "key is AKIAIOSFODNN7EXAMPLE ok"}}},
        {"jsonrpc": "2.0", "id": 5, "method": "tools/call",
         "params": {"name": "redact_text",
                    "arguments": {"text": "password: hunter2 please"}}},
        {"jsonrpc": "2.0", "id": 6, "method": "tools/call",
         "params": {"name": "audit_integrity", "arguments": {}}},
        {"jsonrpc": "2.0", "id": 7, "method": "no/such"},
        {"jsonrpc": "2.0", "id": 8, "method": "tools/call",
         "params": {"name": "execute_request",
                    "arguments": {"request": "x"}}},
    ]
    payload = "\\n".join(json.dumps(r) for r in requests) + "\\n"
    out, _ = proc.communicate(payload, timeout=60)
    assert proc.returncode == 0, proc.returncode
    by_id = {}
    for line in out.splitlines():
        msg = json.loads(line)
        by_id[msg["id"]] = msg
    # initialize handshake
    init = by_id[1]["result"]
    assert init["serverInfo"]["name"] == "guardian-ai"
    assert init["protocolVersion"] == "2024-11-05"
    assert "tools" in init["capabilities"]
    # tool list: exactly the read-only set, nothing executable
    names = {t["name"] for t in by_id[2]["result"]["tools"]}
    assert names == {"classify_request", "scan_sensitive", "redact_text",
                     "audit_integrity", "list_agents"}, names
    # classify: pure analysis routes to the legal agent
    body = json.loads(by_id[3]["result"]["content"][0]["text"])
    assert by_id[3]["result"]["isError"] is False
    assert body["agent"] == "legal"
    assert len(body["tasks"]) > 0
    # scan: pattern names only - the secret itself must not come back
    body = json.loads(by_id[4]["result"]["content"][0]["text"])
    assert "aws_access_key" in body["findings"]
    assert "AKIAIOSFODNN7EXAMPLE" not in by_id[4]["result"]["content"][0]["text"]
    # redact: the secret is replaced, not echoed
    body = json.loads(by_id[5]["result"]["content"][0]["text"])
    assert "<REDACTED:password>" in body["redacted"]
    assert "hunter2" not in body["redacted"]
    # audit_integrity: shape only (ok depends on whether a DB exists)
    body = json.loads(by_id[6]["result"]["content"][0]["text"])
    assert "ok" in body
    # unknown method is a protocol error; unknown tool is a tool error
    assert by_id[7]["error"]["code"] == -32601
    assert by_id[8]["result"]["isError"] is True
""" + FOOTER,

    "chain_migration_guard": HEADER + """
def test():
    import shutil, sqlite3, tempfile
    from guardian_ai.db import (init_database, audit_log, verify_audit_chain,
                                _legacy_chain_hash)

    # Keep the KMS key stable inside this test without touching the
    # developer's real data directory.
    saved_data_dir = os.environ.get('GUARDIANAI_DATA_DIR')
    key_td = tempfile.mkdtemp()
    os.environ['GUARDIANAI_DATA_DIR'] = key_td
    try:
        # Restarting after a tail deletion must not re-sign the truncated
        # chain as the new truth - init is a loader, not a repair oracle.
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, 't.db')
            conn = init_database(path)
            for i in range(3):
                audit_log(conn, 'general', f'req{i}', f'res{i}')
            conn.execute('DROP TRIGGER IF EXISTS audit_no_delete')
            conn.execute('DELETE FROM audit_logs WHERE id=3')
            conn.commit()
            conn.close()

            conn = init_database(path)
            state = conn.execute(
                'SELECT row_count FROM chain_state WHERE id=1').fetchone()
            assert state[0] == 3, state
            v = verify_audit_chain(conn)
            assert v['ok'] is False
            assert 'tail rows deleted' in v['reason']
            conn.close()

        # Clearing signatures must not let a rewrite be re-signed at the
        # next startup either.
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, 't.db')
            conn = init_database(path)
            for i in range(3):
                audit_log(conn, 'general', f'req{i}', f'res{i}')
            conn.execute('DROP TRIGGER IF EXISTS audit_no_update')
            conn.execute("UPDATE audit_logs SET result='forged', chain_hash=NULL")
            conn.commit()
            conn.close()

            conn = init_database(path)
            nulls = conn.execute(
                'SELECT COUNT(*) FROM audit_logs WHERE chain_hash IS NULL'
            ).fetchone()[0]
            assert nulls == 3, nulls
            v = verify_audit_chain(conn)
            assert v['ok'] is False
            assert v['broken_at'] == 1
            conn.close()

        # Dropping chain_state and rewriting the rows into the legacy
        # unhashed shape must not turn init back into a signing oracle:
        # the per-database migration marker outside the DB records that
        # this path already completed its trust-on-first-use migration.
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, 't.db')
            conn = init_database(path)
            for i in range(3):
                audit_log(conn, 'general', f'req{i}', f'res{i}')
            conn.execute('DROP TRIGGER IF EXISTS audit_no_update')
            conn.execute("UPDATE audit_logs SET result='forged', chain_hash=NULL")
            conn.execute('DROP TABLE chain_state')
            conn.commit()
            conn.close()

            conn = init_database(path)
            nulls = conn.execute(
                'SELECT COUNT(*) FROM audit_logs WHERE chain_hash IS NULL'
            ).fetchone()[0]
            assert nulls == 3, nulls
            v = verify_audit_chain(conn)
            assert v['ok'] is False
            assert v['broken_at'] == 1
            conn.close()

        # Deleting every row plus chain_state must not look like a fresh,
        # empty install after restart.
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, 't.db')
            conn = init_database(path)
            for i in range(2):
                audit_log(conn, 'general', f'req{i}', f'res{i}')
            conn.execute('DROP TRIGGER IF EXISTS audit_no_delete')
            conn.execute('DELETE FROM audit_logs')
            conn.execute('DROP TABLE chain_state')
            conn.commit()
            conn.close()

            conn = init_database(path)
            count = conn.execute('SELECT COUNT(*) FROM audit_logs').fetchone()[0]
            assert count == 0
            v = verify_audit_chain(conn)
            assert v['ok'] is False
            assert 'chain_state missing' in v['reason']
            conn.close()

        # A genuine pre-HMAC database still migrates: its intact legacy
        # sha256 chain is the documented trust-on-first-use baseline.
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, 'legacy.db')
            legacy = sqlite3.connect(path)
            legacy.execute('''CREATE TABLE agents (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT UNIQUE NOT NULL,
                model TEXT NOT NULL,
                complexity TEXT DEFAULT 'medium',
                created_at TEXT DEFAULT CURRENT_TIMESTAMP)''')
            legacy.execute('''CREATE TABLE audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                agent TEXT NOT NULL,
                request TEXT NOT NULL,
                result TEXT NOT NULL,
                timestamp TEXT DEFAULT CURRENT_TIMESTAMP,
                chain_hash TEXT,
                FOREIGN KEY (agent) REFERENCES agents (name))''')
            legacy.execute(
                "INSERT INTO agents (name, model) VALUES ('general', 'llama3:8b')")
            prev = ''
            for i in range(2):
                ts = f'2024-01-01 00:00:0{i}'
                h = _legacy_chain_hash(prev, 'general', f'old{i}',
                                       f'result{i}', ts)
                legacy.execute(
                    'INSERT INTO audit_logs (agent, request, result, timestamp, chain_hash) '
                    'VALUES (?, ?, ?, ?, ?)',
                    ('general', f'old{i}', f'result{i}', ts, h))
                prev = h
            legacy.commit()
            legacy.close()

            conn = init_database(path)
            v = verify_audit_chain(conn)
            assert v['ok'] is True, v
            assert v['entries'] == 2
            conn.close()
    finally:
        if saved_data_dir is None:
            os.environ.pop('GUARDIANAI_DATA_DIR', None)
        else:
            os.environ['GUARDIANAI_DATA_DIR'] = saved_data_dir
        shutil.rmtree(key_td, ignore_errors=True)
""" + FOOTER,

    "audit_key_rotation_notice": HEADER + """
def test():
    import json, tempfile
    from pathlib import Path
    names = ('GUARDIANAI_KEY_AUDIT_CHAIN', 'SHIELDAI_KEY_AUDIT_CHAIN',
             'GUARDIANAI_KEY', 'SHIELDAI_KEY', 'GUARDIANAI_DATA_DIR')
    saved = {k: os.environ.pop(k, None) for k in names}
    try:
        with tempfile.TemporaryDirectory() as td:
            os.environ['GUARDIANAI_DATA_DIR'] = td
            from guardian_ai.db import (init_database, audit_log,
                                        verify_audit_chain)
            from guardian_ai.kms import key_reinitialization

            conn = init_database()
            audit_log(conn, 'general', 'request', 'result')
            assert verify_audit_chain(conn)['ok'] is True
            assert key_reinitialization('audit_chain') is None
            conn.close()

            key_dir = Path(td) / '.shield_keys'
            key_path = key_dir / 'audit_chain.key'
            backup_path = key_dir / 'audit_chain.key.backup'
            marker_path = key_dir / 'audit_chain.key.reinitialized'
            corrupt = b'corrupt key material'
            key_path.write_bytes(corrupt)

            conn = init_database()
            v = verify_audit_chain(conn)
            conn.close()
            assert v['ok'] is False and v['broken_at'] == 1
            assert v['key_reinitialized'] is True
            assert v['key_backup_file'] == 'audit_chain.key.backup'
            assert Path(v['key_backup_path']).read_bytes() == corrupt
            assert isinstance(v.get('key_reinitialized_at'), str)
            assert 'audit_chain key reinitialization is recorded' in v['reason']
            assert 'may be caused by the key replacement' in v['reason']
            payload = json.loads(marker_path.read_text(encoding='utf-8'))
            assert payload['service'] == 'audit_chain'
            assert payload['reason'] == 'key file unreadable or invalid'
            assert payload['backup_file'] == 'audit_chain.key.backup'
            assert backup_path.read_bytes() == corrupt

            marker_path.unlink()
            conn = init_database()
            legacy_shape = verify_audit_chain(conn)
            conn.close()
            assert legacy_shape['key_reinitialized'] is True
            assert 'key_reinitialized_at' not in legacy_shape
            assert 'backup: audit_chain.key.backup' in legacy_shape['reason']
    finally:
        os.environ.pop('GUARDIANAI_DATA_DIR', None)
        for k, v in saved.items():
            if v is not None:
                os.environ[k] = v
""" + FOOTER,

    "audit_env_key_rotation_cli_verify": HEADER + """
def test():
    import base64, json, subprocess, tempfile
    key1 = base64.b64encode(b'A' * 32).decode()
    key2 = base64.b64encode(b'B' * 32).decode()
    key_names = ('GUARDIANAI_KEY_AUDIT_CHAIN', 'SHIELDAI_KEY_AUDIT_CHAIN',
                 'GUARDIANAI_KEY', 'SHIELDAI_KEY')
    with tempfile.TemporaryDirectory() as td:
        base_env = os.environ.copy()
        for name in key_names:
            base_env.pop(name, None)
        base_env['GUARDIANAI_DATA_DIR'] = td
        env1 = dict(base_env)
        env1['GUARDIANAI_KEY_AUDIT_CHAIN'] = key1
        env2 = dict(base_env)
        env2['GUARDIANAI_KEY_AUDIT_CHAIN'] = key2

        src_dir = os.path.abspath(os.path.join(
            os.path.dirname(os.path.abspath(__file__)), '..'))
        main_py = os.path.join(src_dir, 'main.py')
        create = ("import sys; sys.path.insert(0, %r); "
                  "from guardian_ai.db import init_database, audit_log; "
                  "conn = init_database(); "
                  "audit_log(conn, 'general', 'pre-rotation request', "
                  "'pre-rotation result'); conn.close()" % src_dir)
        cp = subprocess.run([sys.executable, '-c', create], env=env1,
                            text=True, capture_output=True, timeout=30)
        assert cp.returncode == 0, cp.stderr

        def verify_json(env, *args):
            return subprocess.run(
                [sys.executable, main_py, 'verify', *args, '--json'],
                env=env, text=True, capture_output=True, timeout=30)

        before = verify_json(env1)
        assert before.returncode == 0, before.stderr
        assert json.loads(before.stdout)['ok'] is True

        rotated = verify_json(env2)
        assert rotated.returncode == 0, rotated.stderr
        assert rotated.stderr == '', rotated.stderr
        payload = json.loads(rotated.stdout)
        assert payload['ok'] is False
        assert payload['broken_at'] == 1
        assert payload['key_mismatch_possible'] is True
        assert 'row content or chain_hash was modified' in payload['reason']
        assert 'audit key changed' in payload['reason']

        db_path = os.path.join(td, 'shield_ai.db')
        backup = verify_json(env2, db_path)
        assert backup.returncode == 0, backup.stderr
        backup_payload = json.loads(backup.stdout)
        assert backup_payload['ok'] is False
        assert backup_payload['backup_status'] == 'broken'
        assert backup_payload['file'] == db_path
""" + FOOTER,

    "webui_key_boundary_status": HEADER + """
def test():
    import tempfile
    from pathlib import Path
    names = ('GUARDIANAI_KEY_AUDIT_CHAIN', 'SHIELDAI_KEY_AUDIT_CHAIN',
             'GUARDIANAI_KEY', 'SHIELDAI_KEY', 'GUARDIANAI_DATA_DIR')
    saved = {k: os.environ.pop(k, None) for k in names}
    try:
        with tempfile.TemporaryDirectory() as td:
            os.environ['GUARDIANAI_DATA_DIR'] = td
            from guardian_ai.db import (init_database, audit_log,
                                        verify_audit_chain)
            import guardian_ai.webui as webui

            class Executor:
                llm = None

            conn = init_database()
            audit_log(conn, 'general', 'before reinit one', 'result one')
            audit_log(conn, 'general', 'before reinit two', 'result two')
            healthy = webui._status_payload(conn, Executor())
            assert healthy['chain']['ok'] is True, healthy['chain']
            conn.close()

            key_path = Path(td) / '.shield_keys' / 'audit_chain.key'
            key_path.write_bytes(b'corrupt key material')
            conn = init_database()
            v = verify_audit_chain(conn)
            assert v['ok'] is False and v['broken_at'] == 1
            assert v['key_reinitialized'] is True
            broken = webui._status_payload(conn, Executor())
            assert broken['chain']['ok'] is False, broken['chain']
            assert 'full verification failed' in broken['chain']['tip']

            # The request gate permits this write only after an explicit
            # operator acknowledgement. Even then, the green ambient badge
            # must not come back: the pre-rekey rows remain unverifiable.
            audit_log(conn, 'general', 'acknowledged post-rekey write', 'result')
            assert verify_audit_chain(conn)['ok'] is False
            still_broken = webui._status_payload(conn, Executor())
            assert still_broken['audit_entries'] == 3
            assert still_broken['chain']['ok'] is False, still_broken['chain']
            assert 'full verification failed' in still_broken['chain']['tip']
            conn.close()
    finally:
        os.environ.pop('GUARDIANAI_DATA_DIR', None)
        for k, v in saved.items():
            if v is not None:
                os.environ[k] = v
""" + FOOTER,

    "webui_verify_scope_boundary": HEADER + """
def test():
    import shutil, sqlite3, tempfile
    names = ('GUARDIANAI_KEY_AUDIT_CHAIN', 'SHIELDAI_KEY_AUDIT_CHAIN',
             'GUARDIANAI_KEY', 'SHIELDAI_KEY', 'GUARDIANAI_DATA_DIR')
    saved = {k: os.environ.pop(k, None) for k in names}
    try:
        with tempfile.TemporaryDirectory() as td:
            os.environ['GUARDIANAI_DATA_DIR'] = td
            from guardian_ai.db import (init_database, audit_log,
                                        verify_audit_chain,
                                        _update_chain_state)
            import guardian_ai.webui as webui

            class Executor:
                llm = None

            conn = init_database()
            empty = webui._status_payload(conn, Executor())
            assert empty['chain']['ok'] is True, empty['chain']
            assert empty['chain']['entries'] == 0, empty['chain']

            audit_log(conn, 'general', 'boundary append', 'result')
            appended = webui._status_payload(conn, Executor())
            direct = verify_audit_chain(conn)
            assert direct['ok'] is True and direct['entries'] == 1, direct
            assert appended['chain']['ok'] is True, appended['chain']
            assert appended['chain']['entries'] == 1, appended['chain']

            # A row appended after the first verification is outside that
            # verification's scope. Give it a self-consistent signed tip but
            # an invalid row MAC: the boundary-aware status check must
            # re-verify instead of inheriting the earlier positive result.
            cur = conn.execute(
                'INSERT INTO audit_logs (agent, request, result, timestamp, '
                'latency_ms, chain_hash) VALUES (?, ?, ?, ?, ?, ?)',
                ('general', 'malformed append', 'result',
                 '2026-01-01 00:00:00', None, '0' * 64))
            malformed_id = cur.lastrowid
            conn.commit()
            _update_chain_state(conn)
            direct = verify_audit_chain(conn)
            assert direct['ok'] is False, direct
            assert direct['broken_at'] == malformed_id, direct
            widened = webui._status_payload(conn, Executor())
            assert widened['chain']['entries'] == 2, widened['chain']
            assert widened['chain']['ok'] is False, widened['chain']
            assert 'full verification failed' in widened['chain']['tip']
            conn.close()

            # The same signed boundary in a DIFFERENT database is still a
            # different verification target. Copy a clean chain, then alter
            # a row in the copy: the copy must not inherit the clean file's
            # positive result merely because key/count/head all match.
            base_path = os.path.join(td, 'base.db')
            base = init_database(base_path)
            audit_log(base, 'general', 'clean base row', 'result')
            clean_base = webui._status_payload(base, Executor())
            assert clean_base['chain']['ok'] is True, clean_base['chain']
            base.close()
            copy_path = os.path.join(td, 'copy.db')
            shutil.copyfile(base_path, copy_path)
            copied = sqlite3.connect(copy_path)
            copied.execute('DROP TRIGGER IF EXISTS audit_no_update')
            copied.execute("UPDATE audit_logs SET result='tampered' WHERE id=1")
            copied.commit()
            direct = verify_audit_chain(copied)
            assert direct['ok'] is False and direct['broken_at'] == 1, direct
            copy_status = webui._status_payload(copied, Executor())
            assert copy_status['chain']['ok'] is False, copy_status['chain']
            assert 'full verification failed' in copy_status['chain']['tip']
            copied.close()
    finally:
        os.environ.pop('GUARDIANAI_DATA_DIR', None)
        for k, v in saved.items():
            if v is not None:
                os.environ[k] = v
""" + FOOTER,

    "webui_audit_rewrite_recheck": HEADER + """
def test():
    import sqlite3, tempfile
    names = ('GUARDIANAI_KEY_AUDIT_CHAIN', 'SHIELDAI_KEY_AUDIT_CHAIN',
             'GUARDIANAI_KEY', 'SHIELDAI_KEY', 'GUARDIANAI_DATA_DIR')
    saved = {k: os.environ.pop(k, None) for k in names}
    try:
        with tempfile.TemporaryDirectory() as td:
            os.environ['GUARDIANAI_DATA_DIR'] = td
            from guardian_ai.db import (init_database, audit_log,
                                        verify_audit_chain)
            import guardian_ai.webui as webui

            class Executor:
                llm = None

            # Same-connection rewrite: row_count/head are unchanged, so a
            # cache keyed only by that signed boundary would keep reporting
            # the pre-rewrite verification as green.
            conn = init_database()
            rid = audit_log(conn, 'general', 'original request',
                            'original result')
            first = webui._status_payload(conn, Executor())
            assert first['chain']['ok'] is True, first['chain']
            conn.execute('DROP TRIGGER IF EXISTS audit_no_update')
            conn.execute("UPDATE audit_logs SET result='tampered result' "
                         'WHERE id=?', (rid,))
            conn.commit()
            direct = verify_audit_chain(conn)
            assert direct['ok'] is False and direct['broken_at'] == rid, direct
            second = webui._status_payload(conn, Executor())
            assert second['chain']['ok'] is False, second['chain']
            assert 'full verification failed' in second['chain']['tip']
            conn.close()

            # External-connection rewrite: PRAGMA data_version must make
            # the cached positive result expire even though this
            # connection did not perform the rewrite itself.
            webui._chain_verify_cache = {'scope': None, 'result': None}
            path = os.path.join(td, 'external.db')
            conn = init_database(path)
            rid = audit_log(conn, 'general', 'external original',
                            'original result')
            first = webui._status_payload(conn, Executor())
            assert first['chain']['ok'] is True, first['chain']
            attacker = sqlite3.connect(path)
            attacker.execute('DROP TRIGGER IF EXISTS audit_no_update')
            attacker.execute("UPDATE audit_logs SET result='external tamper' "
                             'WHERE id=?', (rid,))
            attacker.commit()
            attacker.close()
            direct = verify_audit_chain(conn)
            assert direct['ok'] is False and direct['broken_at'] == rid, direct
            second = webui._status_payload(conn, Executor())
            assert second['chain']['ok'] is False, second['chain']
            assert 'full verification failed' in second['chain']['tip']
            conn.close()
    finally:
        os.environ.pop('GUARDIANAI_DATA_DIR', None)
        for k, v in saved.items():
            if v is not None:
                os.environ[k] = v
""" + FOOTER,

    "webui_forged_rewrite_recheck": HEADER + """
def test():
    import json, tempfile, threading, urllib.request
    names = ('GUARDIANAI_KEY_AUDIT_CHAIN', 'SHIELDAI_KEY_AUDIT_CHAIN',
             'GUARDIANAI_KEY', 'SHIELDAI_KEY', 'GUARDIANAI_DATA_DIR')
    saved = {k: os.environ.pop(k, None) for k in names}
    srv = None
    try:
        with tempfile.TemporaryDirectory() as td:
            os.environ['GUARDIANAI_DATA_DIR'] = td
            from guardian_ai.db import (init_database, audit_log,
                                        record_tasks, verify_audit_chain)
            import guardian_ai.webui as webui

            class Executor:
                llm = None

            conn = init_database()
            entry_id = audit_log(conn, 'general', 'original request',
                                 'original result')
            record_tasks(conn, 'general', 'simple',
                         [{'type': 'step', 'description': 'legitimate step'}],
                         audit_entry_id=entry_id)
            first = webui._status_payload(conn, Executor())
            assert first['chain']['ok'] is True, first['chain']
            assert first['chain']['forged_tasks'] == 0, first['chain']

            # A DB-file writer can bypass the append-only trigger and
            # rewrite a work record in place. COUNT(*) does not change, so
            # a count-keyed verification cache would reuse the clean result
            # for a row that was never verified.
            conn.execute('DROP TRIGGER IF EXISTS tasks_no_update')
            conn.execute(
                "UPDATE tasks SET description='forged replacement' WHERE id=1")
            conn.commit()
            direct = verify_audit_chain(conn)
            assert direct['ok'] is False, direct
            assert direct['forged_tasks'] == 1, direct

            second = webui._status_payload(conn, Executor())
            assert second['chain']['ok'] is False, second['chain']
            assert second['chain']['forged_tasks'] == 1, second['chain']
            assert 'forged work-record' in second['chain']['tip'], second['chain']

            from http.server import ThreadingHTTPServer
            srv = ThreadingHTTPServer(('127.0.0.1', 0), webui._Handler)
            srv.token = 'test-tok'
            thread = threading.Thread(target=srv.serve_forever, daemon=True)
            thread.start()
            port = srv.server_address[1]
            req = urllib.request.Request(
                f'http://127.0.0.1:{port}/api/forged',
                headers={'X-Token': 'test-tok'})
            with urllib.request.urlopen(req, timeout=10) as resp:  # nosec B310 - localhost test server
                rows = json.loads(resp.read())
            assert any(r.get('table') == 'tasks'
                       and r.get('description') == 'forged replacement'
                       and r.get('reason') == 'invalid signature'
                       for r in rows), rows
            conn.close()
    finally:
        if srv is not None:
            srv.shutdown()
            srv.server_close()
        os.environ.pop('GUARDIANAI_DATA_DIR', None)
        for k, v in saved.items():
            if v is not None:
                os.environ[k] = v
""" + FOOTER,

    "webui_highwater_cache_expiry": HEADER + """
def test():
    import sqlite3, tempfile
    from pathlib import Path
    names = ('GUARDIANAI_KEY_AUDIT_CHAIN', 'SHIELDAI_KEY_AUDIT_CHAIN',
             'GUARDIANAI_KEY', 'SHIELDAI_KEY', 'GUARDIANAI_DATA_DIR')
    saved = {k: os.environ.pop(k, None) for k in names}
    try:
        import guardian_ai.webui as webui
        from guardian_ai.db import (init_database, audit_log,
                                    verify_audit_chain)

        class Executor:
            llm = None

        # The high-water store is a separate file from the main database.
        # Editing it out-of-band touches neither the signed chain boundary
        # nor the database revision, so a cache scoped only to those would
        # keep returning the pre-edit verification as green.
        with tempfile.TemporaryDirectory() as td:
            os.environ['GUARDIANAI_DATA_DIR'] = td
            webui._chain_verify_cache = {'scope': None, 'result': None}
            conn = init_database(os.path.join(td, 'store-edit.db'))
            audit_log(conn, 'general', 'request one', 'result one')
            audit_log(conn, 'general', 'request two', 'result two')
            first = webui._status_payload(conn, Executor())
            assert first['chain']['ok'] is True, first['chain']
            store = Path(td) / '.shield_keys' / 'audit_chain_highwater.db'
            assert store.exists()
            hw = sqlite3.connect(str(store))
            hw.execute('UPDATE chain_highwater SET tip_id = tip_id + 100')
            hw.commit()
            hw.close()
            direct = verify_audit_chain(conn)
            assert direct['ok'] is False, direct
            second = webui._status_payload(conn, Executor())
            assert second['chain']['ok'] is False, second['chain']
            assert 'full verification failed' in second['chain']['tip']
            conn.close()

        # The high-water signing key is independent of the audit-chain key.
        # Replacing it out-of-band invalidates every stored high-water
        # signature, so the pre-replacement green result must expire even
        # though neither the database nor the audit key changed.
        with tempfile.TemporaryDirectory() as td:
            os.environ['GUARDIANAI_DATA_DIR'] = td
            webui._chain_verify_cache = {'scope': None, 'result': None}
            conn = init_database(os.path.join(td, 'key-replaced.db'))
            audit_log(conn, 'general', 'request one', 'result one')
            first = webui._status_payload(conn, Executor())
            assert first['chain']['ok'] is True, first['chain']
            key_file = (Path(td) / '.shield_keys' /
                        'audit_chain_highwater.key')
            assert key_file.exists()
            key_file.write_bytes(os.urandom(32))
            direct = verify_audit_chain(conn)
            assert direct['ok'] is False, direct
            second = webui._status_payload(conn, Executor())
            assert second['chain']['ok'] is False, second['chain']
            assert 'full verification failed' in second['chain']['tip']
            conn.close()

        # An UNCHANGED high-water input set must still hit the cache -
        # otherwise the cache would be dead code and every poll would
        # re-walk the whole chain.
        with tempfile.TemporaryDirectory() as td:
            os.environ['GUARDIANAI_DATA_DIR'] = td
            webui._chain_verify_cache = {'scope': None, 'result': None}
            conn = init_database(os.path.join(td, 'cache-live.db'))
            audit_log(conn, 'general', 'request one', 'result one')
            first = webui._status_payload(conn, Executor())
            assert first['chain']['ok'] is True, first['chain']
            cached_scope = webui._chain_verify_cache['scope']
            cached_result = webui._chain_verify_cache['result']
            assert cached_scope is not None and cached_result is not None
            second = webui._status_payload(conn, Executor())
            assert second['chain']['ok'] is True, second['chain']
            # A cache hit returns the stored object itself; a miss would
            # re-walk the chain and store a fresh dict.
            assert webui._chain_verify_cache['result'] is cached_result
            conn.close()
    finally:
        webui._chain_verify_cache = {'scope': None, 'result': None}
        os.environ.pop('GUARDIANAI_DATA_DIR', None)
        for k, v in saved.items():
            if v is not None:
                os.environ[k] = v
""" + FOOTER,

    "chain_delimiter_boundary_tamper": HEADER + """
def test():
    import tempfile
    from guardian_ai.db import (init_database, audit_log, verify_audit_chain,
                                _legacy_keyed_chain_hash, _update_chain_state)

    with tempfile.TemporaryDirectory() as td:
        conn = init_database(os.path.join(td, 'tamper.db'))
        rid = audit_log(conn, 'general', 'a|x', 'y')
        assert verify_audit_chain(conn)['ok'] is True
        conn.execute('DROP TRIGGER IF EXISTS audit_no_update')
        conn.execute("UPDATE audit_logs SET request='a', result='x|y' WHERE id=?",
                     (rid,))
        conn.commit()
        v = verify_audit_chain(conn)
        assert v['ok'] is False and v['broken_at'] == rid, v
        conn.close()

    with tempfile.TemporaryDirectory() as td:
        conn = init_database(os.path.join(td, 'mixed.db'))
        ts = '2024-01-01 00:00:00'
        legacy_hash = _legacy_keyed_chain_hash(
            '', 'general', 'legacy', 'row', ts)
        conn.execute(
            'INSERT INTO audit_logs (agent, request, result, timestamp, chain_hash) '
            'VALUES (?, ?, ?, ?, ?)',
            ('general', 'legacy', 'row', ts, legacy_hash))
        conn.commit()
        _update_chain_state(conn)
        conn.close()
        conn = init_database(os.path.join(td, 'mixed.db'))
        v = verify_audit_chain(conn)
        assert v['ok'] is True and v['legacy_hash_rows'] == 1, v
        audit_log(conn, 'general', 'new', 'row')
        v = verify_audit_chain(conn)
        assert v['ok'] is True and v['entries'] == 2, v
        special = 'line1' + chr(10) + 'line2' + chr(0) + '|pipe|日本語🙂'
        rid = audit_log(conn, 'general', special, special)
        got = conn.execute(
            'SELECT request, result FROM audit_logs WHERE id=?', (rid,)).fetchone()
        assert got == (special, special)
        assert verify_audit_chain(conn)['ok'] is True
        conn.close()
""" + FOOTER,

    "chain_metadata_authenticated": HEADER + """
def test():
    import tempfile
    from guardian_ai.db import (init_database, audit_log, verify_audit_chain,
                                _chain_hash, _update_chain_state)

    with tempfile.TemporaryDirectory() as td:
        conn = init_database(os.path.join(td, 'latency.db'))
        rid = audit_log(conn, 'general', 'latency probe', 'result',
                        latency_ms=123)
        v = verify_audit_chain(conn)
        assert v['ok'] is True, v
        assert v['v3_hash_rows'] == 1, v
        assert v['metadata_authenticated_rows'] == 1, v
        assert v['metadata_unauthenticated_rows'] == 0, v

        # A DB-file writer can drop the append-only trigger; the keyed
        # chain is the layer that must still notice the edit. latency_ms is
        # shown as part of the audit entry, so rewriting it must not pass.
        conn.execute('DROP TRIGGER IF EXISTS audit_no_update')
        conn.execute('UPDATE audit_logs SET latency_ms=999 WHERE id=?', (rid,))
        conn.commit()
        v = verify_audit_chain(conn)
        assert v['ok'] is False and v['broken_at'] == rid, v
        conn.close()

    with tempfile.TemporaryDirectory() as td:
        conn = init_database(os.path.join(td, 'ids.db'))
        first = audit_log(conn, 'general', 'id one', 'result')
        audit_log(conn, 'general', 'id two', 'result')
        conn.execute('DROP TRIGGER IF EXISTS audit_no_update')
        # Preserve sort order while rewriting the identifier. Without id in
        # the row MAC this left the chain unchanged while audit-entry
        # references were retargeted.
        conn.execute('UPDATE audit_logs SET id=0 WHERE id=?', (first,))
        conn.commit()
        v = verify_audit_chain(conn)
        assert v['ok'] is False and v['broken_at'] == 0, v
        conn.close()

    with tempfile.TemporaryDirectory() as td:
        conn = init_database(os.path.join(td, 'mixed.db'))
        ts = '2024-01-01 00:00:00'
        v2_hash = _chain_hash('', 'general', 'old', 'row', ts)
        conn.execute(
            'INSERT INTO audit_logs (agent, request, result, timestamp, '
            'latency_ms, chain_hash) VALUES (?, ?, ?, ?, ?, ?)',
            ('general', 'old', 'row', ts, 555, v2_hash))
        conn.commit()
        _update_chain_state(conn)
        conn.close()
        conn = init_database(os.path.join(td, 'mixed.db'))
        v = verify_audit_chain(conn)
        assert v['ok'] is True, v
        assert v['v2_hash_rows'] == 1, v
        assert v['metadata_unauthenticated_rows'] == 1, v

        audit_log(conn, 'general', 'new', 'row', latency_ms=5)
        v = verify_audit_chain(conn)
        assert v['ok'] is True and v['entries'] == 2, v
        assert v['metadata_authenticated_rows'] == 1, v
        assert v['metadata_unauthenticated_rows'] == 1, v
        conn.close()
""" + FOOTER,

    "chain_rollback_highwater": HEADER + """
def test():
    import tempfile
    from guardian_ai.db import init_database, audit_log, verify_audit_chain

    saved_data_dir = os.environ.get('GUARDIANAI_DATA_DIR')
    try:
        with tempfile.TemporaryDirectory() as keydir:
            os.environ['GUARDIANAI_DATA_DIR'] = keydir
            with tempfile.TemporaryDirectory() as td:
                conn = init_database(os.path.join(td, 'rollback.db'))
                for i in range(3):
                    audit_log(conn, 'general', f'req{i}', f'res{i}')
                state3 = conn.execute(
                    'SELECT row_count, head, state_hmac FROM chain_state '
                    'WHERE id=1').fetchone()
                for i in range(3, 5):
                    audit_log(conn, 'general', f'req{i}', f'res{i}')
                v = verify_audit_chain(conn)
                assert v['ok'] is True, v
                assert v['highwater_anchor'] is True, v
                assert v['highwater_tip_id'] == 5, v

                conn.execute('DROP TRIGGER IF EXISTS audit_no_delete')
                conn.execute('DELETE FROM audit_logs WHERE id IN (4, 5)')
                conn.execute(
                    'UPDATE chain_state SET row_count=?, head=?, state_hmac=? '
                    'WHERE id=1', state3)
                conn.commit()
                v = verify_audit_chain(conn)
                assert v['ok'] is False, v
                assert v['rollback_detected'] is True, v
                assert 'high-water mark' in v['reason'], v
                conn.close()

            with tempfile.TemporaryDirectory() as td:
                conn = init_database(os.path.join(td, 'empty-replay.db'))
                empty_state = conn.execute(
                    'SELECT row_count, head, state_hmac FROM chain_state '
                    'WHERE id=1').fetchone()
                for i in range(2):
                    audit_log(conn, 'general', f'req{i}', f'res{i}')
                conn.execute('DROP TRIGGER IF EXISTS audit_no_delete')
                conn.execute('DELETE FROM audit_logs')
                conn.execute(
                    'UPDATE chain_state SET row_count=?, head=?, state_hmac=? '
                    'WHERE id=1', empty_state)
                conn.commit()
                v = verify_audit_chain(conn)
                assert v['ok'] is False, v
                assert v['rollback_detected'] is True, v
                assert 'high-water mark' in v['reason'], v
                conn.close()
    finally:
        if saved_data_dir is None:
            os.environ.pop('GUARDIANAI_DATA_DIR', None)
        else:
            os.environ['GUARDIANAI_DATA_DIR'] = saved_data_dir
""" + FOOTER,

    "chain_highwater_store_missing_fail_closed": HEADER + """
def test():
    import shutil, sqlite3, tempfile
    from pathlib import Path
    from guardian_ai.db import (init_database, audit_log, verify_audit_chain,
                                _chain_highwater_presence_marker)

    saved_data_dir = os.environ.get('GUARDIANAI_DATA_DIR')
    try:
        with tempfile.TemporaryDirectory() as keydir:
            os.environ['GUARDIANAI_DATA_DIR'] = keydir
            store = (Path(keydir) / '.shield_keys' /
                     'audit_chain_highwater.db')
            with tempfile.TemporaryDirectory() as td:
                path = os.path.join(td, 'live.db')
                empty_snapshot = os.path.join(td, 'empty.snapshot')
                snap2 = os.path.join(td, 'snap2.db')
                conn = init_database(path)
                fresh = verify_audit_chain(conn)
                assert fresh['ok'] is True, fresh
                assert fresh['entries'] == 0, fresh
                assert fresh['highwater_anchor'] is False, fresh
                assert not store.exists()
                shutil.copyfile(path, empty_snapshot)

                for i in range(2):
                    audit_log(conn, 'general', f'early{i}', f'result{i}')
                shutil.copyfile(path, snap2)
                for i in range(2, 5):
                    audit_log(conn, 'general', f'later{i}', f'result{i}')
                clean = verify_audit_chain(conn)
                assert clean['ok'] is True, clean
                assert clean['highwater_anchor'] is True, clean
                marker = _chain_highwater_presence_marker(path)
                assert marker.exists()
                conn.close()

                shutil.copyfile(snap2, path)
                store.unlink()
                conn = init_database(path)
                missing = verify_audit_chain(conn)
                conn.close()
                assert missing['ok'] is False, missing
                assert 'rollback_detected' not in missing, missing
                assert missing['highwater_missing'] is True, missing
                assert 'high-water store is missing' in missing['reason'], missing
                assert not store.exists()

                shutil.copyfile(empty_snapshot, path)
                conn = init_database(path)
                empty_rollback = verify_audit_chain(conn)
                conn.close()
                assert empty_rollback['ok'] is False, empty_rollback
                assert empty_rollback['highwater_missing'] is True, empty_rollback
                assert 'rollback evidence was removed' in empty_rollback['reason'], empty_rollback

        with tempfile.TemporaryDirectory() as keydir:
            os.environ['GUARDIANAI_DATA_DIR'] = keydir
            store = (Path(keydir) / '.shield_keys' /
                     'audit_chain_highwater.db')
            with tempfile.TemporaryDirectory() as td:
                path = os.path.join(td, 'row-deleted.db')
                conn = init_database(path)
                audit_log(conn, 'general', 'anchored', 'result')
                assert verify_audit_chain(conn)['ok'] is True
                conn.close()

                resolved = str(Path(path).resolve())
                hw = sqlite3.connect(str(store))
                hw.execute('DELETE FROM chain_highwater WHERE db_path = ?',
                           (resolved,))
                hw.commit()
                hw.close()
                conn = init_database(path)
                missing_row = verify_audit_chain(conn)
                conn.close()
                assert missing_row['ok'] is False, missing_row
                assert 'rollback_detected' not in missing_row, missing_row
                assert missing_row['highwater_missing'] is True, missing_row
                assert 'high-water record is missing' in missing_row['reason'], missing_row
                hw = sqlite3.connect(str(store))
                row = hw.execute(
                    'SELECT 1 FROM chain_highwater WHERE db_path = ?',
                    (resolved,)).fetchone()
                hw.close()
                assert row is None

        with tempfile.TemporaryDirectory() as keydir:
            os.environ['GUARDIANAI_DATA_DIR'] = keydir
            store = (Path(keydir) / '.shield_keys' /
                     'audit_chain_highwater.db')
            with tempfile.TemporaryDirectory() as td:
                path = os.path.join(td, 'upgrade.db')
                conn = init_database(path)
                audit_log(conn, 'general', 'pre-upgrade anchor', 'result')
                marker = _chain_highwater_presence_marker(path)
                assert marker.exists()
                marker.unlink()
                conn.close()

                conn = init_database(path)
                upgraded = verify_audit_chain(conn)
                conn.close()
                assert upgraded['ok'] is True, upgraded
                assert marker.exists()
                store.unlink()
                conn = init_database(path)
                missing_after_upgrade = verify_audit_chain(conn)
                conn.close()
                assert missing_after_upgrade['ok'] is False, missing_after_upgrade
                assert missing_after_upgrade['highwater_missing'] is True, missing_after_upgrade
    finally:
        if saved_data_dir is None:
            os.environ.pop('GUARDIANAI_DATA_DIR', None)
        else:
            os.environ['GUARDIANAI_DATA_DIR'] = saved_data_dir
""" + FOOTER,


    "chain_highwater_initial_write_failure": HEADER + """
def test():
    import tempfile, warnings
    from pathlib import Path
    from unittest import mock
    import guardian_ai.db as dbm
    from guardian_ai.db import (init_database, audit_log, verify_audit_chain,
                                _chain_highwater_store,
                                _chain_highwater_presence_marker,
                                _legacy_keyed_chain_hash, _update_chain_state)

    saved_data_dir = os.environ.get('GUARDIANAI_DATA_DIR')
    try:
        with tempfile.TemporaryDirectory() as keydir:
            os.environ['GUARDIANAI_DATA_DIR'] = keydir
            with tempfile.TemporaryDirectory() as td:
                path = os.path.join(td, 'initial-anchor-failure.db')
                conn = init_database(path)
                store = _chain_highwater_store()
                real_connect = dbm.sqlite3.connect

                def failing_connect(target, *args, **kwargs):
                    if str(target) == str(store):
                        raise dbm.sqlite3.OperationalError(
                            'simulated transient store write failure')
                    return real_connect(target, *args, **kwargs)

                with warnings.catch_warnings(record=True) as caught:
                    warnings.simplefilter('always')
                    with mock.patch.object(dbm.sqlite3, 'connect', failing_connect):
                        rid = audit_log(conn, 'general', 'probe', 'result')
                assert rid == 1
                assert any('high-water' in str(w.message) for w in caught), caught
                assert not store.exists()
                assert not _chain_highwater_presence_marker(path).exists()
                v = verify_audit_chain(conn)
                conn.close()
                assert v['ok'] is False, v
                assert v.get('highwater_missing') is True, v
                assert 'initial high-water anchor' in v['reason'], v

        with tempfile.TemporaryDirectory() as keydir:
            os.environ['GUARDIANAI_DATA_DIR'] = keydir
            with tempfile.TemporaryDirectory() as td:
                path = os.path.join(td, 'presence-failure.db')
                conn = init_database(path)
                store = _chain_highwater_store()
                marker = _chain_highwater_presence_marker(path)
                real_write_text = Path.write_text

                def failing_write_text(self, *args, **kwargs):
                    if self == marker:
                        raise OSError('simulated presence-marker write failure')
                    return real_write_text(self, *args, **kwargs)

                with warnings.catch_warnings(record=True) as caught:
                    warnings.simplefilter('always')
                    with mock.patch.object(Path, 'write_text', failing_write_text):
                        rid = audit_log(conn, 'general', 'probe', 'result')
                assert rid == 1
                assert any('high-water' in str(w.message) for w in caught), caught
                assert store.exists()
                assert not marker.exists()
                v = verify_audit_chain(conn)
                conn.close()
                assert v['ok'] is False, v
                assert v.get('highwater_anchor') is True, v
                assert v.get('highwater_marker_missing') is True, v
                assert 'presence marker' in v['reason'], v

        with tempfile.TemporaryDirectory() as keydir:
            os.environ['GUARDIANAI_DATA_DIR'] = keydir
            with tempfile.TemporaryDirectory() as td:
                path = os.path.join(td, 'init-anchor-failure.db')
                conn = init_database(path)
                ts = '2024-01-01 00:00:00'
                legacy_hash = _legacy_keyed_chain_hash(
                    '', 'general', 'legacy', 'row', ts)
                conn.execute(
                    'INSERT INTO audit_logs (agent, request, result, timestamp, chain_hash) '
                    'VALUES (?, ?, ?, ?, ?)',
                    ('general', 'legacy', 'row', ts, legacy_hash))
                conn.commit()
                _update_chain_state(conn)
                conn.close()
                store = _chain_highwater_store()
                real_connect = dbm.sqlite3.connect

                def failing_init_connect(target, *args, **kwargs):
                    if str(target) == str(store):
                        raise dbm.sqlite3.OperationalError(
                            'simulated init store write failure')
                    return real_connect(target, *args, **kwargs)

                with warnings.catch_warnings(record=True) as caught:
                    warnings.simplefilter('always')
                    with mock.patch.object(dbm.sqlite3, 'connect', failing_init_connect):
                        conn = init_database(path)
                assert any('high-water' in str(w.message) for w in caught), caught
                v = verify_audit_chain(conn)
                conn.close()
                assert v['ok'] is False, v
                assert v.get('highwater_missing') is True, v
                assert 'initial high-water anchor' in v['reason'], v

        with tempfile.TemporaryDirectory() as keydir:
            os.environ['GUARDIANAI_DATA_DIR'] = keydir
            with tempfile.TemporaryDirectory() as td:
                conn = init_database(os.path.join(td, 'fresh.db'))
                fresh = verify_audit_chain(conn)
                conn.close()
                assert fresh['ok'] is True, fresh
                assert fresh['entries'] == 0, fresh
                assert fresh['highwater_anchor'] is False, fresh
    finally:
        if saved_data_dir is None:
            os.environ.pop('GUARDIANAI_DATA_DIR', None)
        else:
            os.environ['GUARDIANAI_DATA_DIR'] = saved_data_dir
""" + FOOTER,

    "chain_highwater_reanchor_visible": HEADER + """
def test():
    import tempfile, warnings
    from pathlib import Path
    from unittest import mock
    import guardian_ai.db as dbm
    from guardian_ai.db import (init_database, audit_log, verify_audit_chain,
                                _chain_highwater_store,
                                _chain_highwater_presence_marker)

    def store_failure_patch(store):
        real_connect = dbm.sqlite3.connect

        def failing_connect(target, *args, **kwargs):
            if str(target) == str(store):
                raise dbm.sqlite3.OperationalError(
                    'simulated transient store write failure')
            return real_connect(target, *args, **kwargs)

        return mock.patch.object(dbm.sqlite3, 'connect', failing_connect)

    def reanchors(caught):
        return [str(w.message) for w in caught
                if 'trust-on-first-use anchor write' in str(w.message)]

    def assert_reanchor_message(caught, path):
        messages = reanchors(caught)
        assert len(messages) == 1, messages
        message = messages[0]
        assert 'anchor write completed at' in message
        assert str(_chain_highwater_store()) in message
        assert str(_chain_highwater_presence_marker(path)) in message
        assert 'continuity before the anchor' in message

    saved_data_dir = os.environ.get('GUARDIANAI_DATA_DIR')
    try:
        with tempfile.TemporaryDirectory() as keydir:
            os.environ['GUARDIANAI_DATA_DIR'] = keydir
            with tempfile.TemporaryDirectory() as td:
                path = os.path.join(td, 'store-reanchor.db')
                conn = init_database(path)
                store = _chain_highwater_store()
                with warnings.catch_warnings(record=True) as first:
                    warnings.simplefilter('always')
                    with store_failure_patch(store):
                        audit_log(conn, 'general', 'probe', 'result')
                assert not reanchors(first)
                assert any('missing or could not be updated' in str(w.message)
                           for w in first), first
                assert verify_audit_chain(conn)['ok'] is False
                conn.close()

                with warnings.catch_warnings(record=True) as recovered:
                    warnings.simplefilter('always')
                    conn = init_database(path)
                assert_reanchor_message(recovered, path)
                assert verify_audit_chain(conn)['ok'] is True
                conn.close()

        with tempfile.TemporaryDirectory() as keydir:
            os.environ['GUARDIANAI_DATA_DIR'] = keydir
            with tempfile.TemporaryDirectory() as td:
                path = os.path.join(td, 'marker-reanchor.db')
                conn = init_database(path)
                marker = _chain_highwater_presence_marker(path)
                real_write_text = Path.write_text

                def failing_write_text(self, *args, **kwargs):
                    if self == marker:
                        raise OSError('simulated presence-marker write failure')
                    return real_write_text(self, *args, **kwargs)

                with warnings.catch_warnings(record=True) as first:
                    warnings.simplefilter('always')
                    with mock.patch.object(Path, 'write_text', failing_write_text):
                        audit_log(conn, 'general', 'probe', 'result')
                assert not reanchors(first)
                assert verify_audit_chain(conn)['ok'] is False
                conn.close()

                with warnings.catch_warnings(record=True) as recovered:
                    warnings.simplefilter('always')
                    conn = init_database(path)
                assert_reanchor_message(recovered, path)
                assert verify_audit_chain(conn)['ok'] is True
                conn.close()

        with tempfile.TemporaryDirectory() as keydir:
            os.environ['GUARDIANAI_DATA_DIR'] = keydir
            with tempfile.TemporaryDirectory() as td:
                path = os.path.join(td, 'append-reanchor.db')
                conn = init_database(path)
                store = _chain_highwater_store()
                with warnings.catch_warnings(record=True):
                    warnings.simplefilter('always')
                    with store_failure_patch(store):
                        audit_log(conn, 'general', 'first', 'row')
                with warnings.catch_warnings(record=True) as recovered:
                    warnings.simplefilter('always')
                    audit_log(conn, 'general', 'second', 'row')
                assert_reanchor_message(recovered, path)
                assert verify_audit_chain(conn)['ok'] is True
                conn.close()

        with tempfile.TemporaryDirectory() as keydir:
            os.environ['GUARDIANAI_DATA_DIR'] = keydir
            with tempfile.TemporaryDirectory() as td:
                conn = init_database(os.path.join(td, 'fresh.db'))
                with warnings.catch_warnings(record=True) as caught:
                    warnings.simplefilter('always')
                    audit_log(conn, 'general', 'first', 'row')
                assert reanchors(caught) == [], caught
                assert verify_audit_chain(conn)['ok'] is True
                conn.close()
    finally:
        if saved_data_dir is None:
            os.environ.pop('GUARDIANAI_DATA_DIR', None)
        else:
            os.environ['GUARDIANAI_DATA_DIR'] = saved_data_dir
""" + FOOTER,

    "chain_highwater_reanchor_persistent": HEADER + """
def test():
    import sqlite3, tempfile, warnings
    from datetime import datetime
    from pathlib import Path
    from unittest import mock
    import guardian_ai.db as dbm
    from guardian_ai.db import (init_database, audit_log, verify_audit_chain,
                                _chain_highwater_store,
                                _chain_highwater_presence_marker,
                                _chain_highwater_reanchor_event_hmac)

    def store_failure_patch(store):
        real_connect = dbm.sqlite3.connect

        def failing_connect(target, *args, **kwargs):
            if str(target) == str(store):
                raise dbm.sqlite3.OperationalError(
                    'simulated transient store write failure')
            return real_connect(target, *args, **kwargs)

        return mock.patch.object(dbm.sqlite3, 'connect', failing_connect)

    def assert_latest(v, tip_id, row_count, at_startup):
        assert v['ok'] is True, v
        assert v['highwater_trust_on_first_use_events'] == 1, v
        assert v['highwater_trust_on_first_use_invalid'] == 0, v
        latest = v['highwater_trust_on_first_use_latest']
        assert latest is not None, v
        datetime.fromisoformat(latest['occurred_at'])
        assert latest['tip_id'] == tip_id, latest
        assert latest['row_count'] == row_count, latest
        assert latest['at_startup'] is at_startup, latest
        assert latest['cause'] == 'undetermined', latest
        assert latest['continuity_before_anchor_independently_proven'] is False, latest
        return latest

    saved_data_dir = os.environ.get('GUARDIANAI_DATA_DIR')
    try:
        with tempfile.TemporaryDirectory() as keydir:
            os.environ['GUARDIANAI_DATA_DIR'] = keydir
            with tempfile.TemporaryDirectory() as td:
                path = os.path.join(td, 'startup-event.db')
                conn = init_database(path)
                store = _chain_highwater_store()
                with warnings.catch_warnings(record=True):
                    warnings.simplefilter('always')
                    with store_failure_patch(store):
                        audit_log(conn, 'general', 'probe', 'result')
                conn.close()

                with warnings.catch_warnings(record=True):
                    warnings.simplefilter('always')
                    conn = init_database(path)
                v = verify_audit_chain(conn)
                latest = assert_latest(v, 1, 1, True)
                head = conn.execute(
                    'SELECT chain_hash FROM audit_logs WHERE id=1').fetchone()[0]
                assert latest['head'] == head, latest

                hw = sqlite3.connect(str(store))
                rows = hw.execute(
                    'SELECT occurred_at, tip_id, row_count, head, at_startup, '
                    'row_hmac FROM chain_highwater_reanchor_event').fetchall()
                hw.close()
                assert len(rows) == 1, rows
                expected = _chain_highwater_reanchor_event_hmac(
                    str(Path(path).resolve()), rows[0][0], rows[0][1],
                    rows[0][2], rows[0][3], bool(rows[0][4]))
                assert rows[0][5] == expected
                conn.close()

                conn = init_database(path)
                reopened = verify_audit_chain(conn)
                assert_latest(reopened, 1, 1, True)
                conn.close()

        with tempfile.TemporaryDirectory() as keydir:
            os.environ['GUARDIANAI_DATA_DIR'] = keydir
            with tempfile.TemporaryDirectory() as td:
                path = os.path.join(td, 'append-event.db')
                conn = init_database(path)
                store = _chain_highwater_store()
                with warnings.catch_warnings(record=True):
                    warnings.simplefilter('always')
                    with store_failure_patch(store):
                        audit_log(conn, 'general', 'first', 'row')
                with warnings.catch_warnings(record=True):
                    warnings.simplefilter('always')
                    audit_log(conn, 'general', 'second', 'row')
                v = verify_audit_chain(conn)
                assert_latest(v, 2, 2, False)
                conn.close()

        with tempfile.TemporaryDirectory() as keydir:
            os.environ['GUARDIANAI_DATA_DIR'] = keydir
            with tempfile.TemporaryDirectory() as td:
                path = os.path.join(td, 'marker-event.db')
                conn = init_database(path)
                marker = _chain_highwater_presence_marker(path)
                real_write_text = Path.write_text

                def failing_write_text(self, *args, **kwargs):
                    if self == marker:
                        raise OSError('simulated presence-marker write failure')
                    return real_write_text(self, *args, **kwargs)

                with warnings.catch_warnings(record=True):
                    warnings.simplefilter('always')
                    with mock.patch.object(Path, 'write_text', failing_write_text):
                        audit_log(conn, 'general', 'probe', 'result')
                conn.close()
                with warnings.catch_warnings(record=True):
                    warnings.simplefilter('always')
                    conn = init_database(path)
                v = verify_audit_chain(conn)
                assert_latest(v, 1, 1, True)

                store = _chain_highwater_store()
                hw = sqlite3.connect(str(store))
                hw.execute(
                    "UPDATE chain_highwater_reanchor_event "
                    "SET occurred_at = occurred_at || 'tampered'")
                hw.commit()
                hw.close()
                tampered = verify_audit_chain(conn)
                assert tampered['ok'] is True, tampered
                assert tampered['highwater_trust_on_first_use_events'] == 0, tampered
                assert tampered['highwater_trust_on_first_use_invalid'] == 1, tampered
                assert tampered['highwater_trust_on_first_use_latest'] is None, tampered
                conn.close()

        with tempfile.TemporaryDirectory() as keydir:
            os.environ['GUARDIANAI_DATA_DIR'] = keydir
            with tempfile.TemporaryDirectory() as td:
                conn = init_database(os.path.join(td, 'fresh.db'))
                audit_log(conn, 'general', 'ordinary first row', 'result')
                fresh = verify_audit_chain(conn)
                assert fresh['ok'] is True, fresh
                assert fresh['highwater_trust_on_first_use_events'] == 0, fresh
                assert fresh['highwater_trust_on_first_use_invalid'] == 0, fresh
                assert fresh['highwater_trust_on_first_use_latest'] is None, fresh
                conn.close()
    finally:
        if saved_data_dir is None:
            os.environ.pop('GUARDIANAI_DATA_DIR', None)
        else:
            os.environ['GUARDIANAI_DATA_DIR'] = saved_data_dir
""" + FOOTER,

    "chain_highwater_reanchor_binding_atomic": HEADER + """
def test():
    import sqlite3, tempfile, warnings
    from pathlib import Path
    from unittest import mock
    import guardian_ai.db as dbm
    from guardian_ai.db import (init_database, audit_log, verify_audit_chain,
                                _chain_highwater_store,
                                _chain_highwater_presence_marker,
                                _chain_highwater_reanchor_binding_hmac,
                                _chain_highwater_reanchor_event_chain_head)

    def store_failure_patch(store):
        real_connect = dbm.sqlite3.connect

        def failing_connect(target, *args, **kwargs):
            if str(target) == str(store):
                raise dbm.sqlite3.OperationalError(
                    'simulated transient store write failure')
            return real_connect(target, *args, **kwargs)

        return mock.patch.object(dbm.sqlite3, 'connect', failing_connect)

    saved_data_dir = os.environ.get('GUARDIANAI_DATA_DIR')
    try:
        with tempfile.TemporaryDirectory() as keydir:
            os.environ['GUARDIANAI_DATA_DIR'] = keydir
            with tempfile.TemporaryDirectory() as td:
                path = os.path.join(td, 'bound-events.db')
                conn = init_database(path)
                store = _chain_highwater_store()
                with warnings.catch_warnings():
                    warnings.simplefilter('ignore')
                    with store_failure_patch(store):
                        audit_log(conn, 'general', 'first', 'row')
                conn.close()
                with warnings.catch_warnings():
                    warnings.simplefilter('ignore')
                    conn = init_database(path)
                v = verify_audit_chain(conn)
                assert v['ok'] is True, v
                assert v['highwater_trust_on_first_use_events'] == 1, v
                assert v['highwater_trust_on_first_use_binding_present'] is True, v
                assert v['highwater_trust_on_first_use_binding_valid'] is True, v
                assert v['highwater_trust_on_first_use_binding_mismatch'] is False, v
                assert v['highwater_trust_on_first_use_pending'] == 0, v

                hw = sqlite3.connect(str(store))
                binding = hw.execute(
                    'SELECT reanchor_event_chain_count, '
                    'reanchor_event_chain_head, reanchor_event_chain_hmac '
                    'FROM chain_highwater WHERE db_path = ?',
                    (str(Path(path).resolve()),)).fetchone()
                event_macs = [r[0] for r in hw.execute(
                    'SELECT row_hmac FROM chain_highwater_reanchor_event '
                    'WHERE db_path = ? ORDER BY id',
                    (str(Path(path).resolve()),)).fetchall()]
                hw.close()
                assert binding is not None
                assert binding[0] == 1, binding
                assert binding[1] == _chain_highwater_reanchor_event_chain_head(
                    event_macs), (binding, event_macs)
                assert binding[2] == _chain_highwater_reanchor_binding_hmac(
                    str(Path(path).resolve()), binding[0], binding[1]), binding

                marker = _chain_highwater_presence_marker(path)
                marker.unlink()
                conn.close()
                with warnings.catch_warnings():
                    warnings.simplefilter('ignore')
                    conn = init_database(path)
                two = verify_audit_chain(conn)
                assert two['highwater_trust_on_first_use_events'] == 2, two
                assert two['highwater_trust_on_first_use_binding_valid'] is True, two

                hw = sqlite3.connect(str(store))
                hw.execute(
                    'DELETE FROM chain_highwater_reanchor_event '
                    'WHERE db_path = ?',
                    (str(Path(path).resolve()),))
                hw.commit()
                hw.close()
                deleted = verify_audit_chain(conn)
                assert deleted['ok'] is True, deleted
                assert deleted['highwater_trust_on_first_use_events'] == 0, deleted
                assert deleted['highwater_trust_on_first_use_invalid'] == 0, deleted
                assert deleted['highwater_trust_on_first_use_binding_present'] is True, deleted
                assert deleted['highwater_trust_on_first_use_binding_valid'] is False, deleted
                assert deleted['highwater_trust_on_first_use_binding_mismatch'] is True, deleted
                conn.close()

                marker.unlink()
                with warnings.catch_warnings():
                    warnings.simplefilter('ignore')
                    conn = init_database(path)
                rebound = verify_audit_chain(conn)
                assert rebound['ok'] is True, rebound
                assert rebound['highwater_trust_on_first_use_events'] == 1, rebound
                assert rebound['highwater_trust_on_first_use_binding_valid'] is False, rebound
                assert rebound['highwater_trust_on_first_use_binding_mismatch'] is True, rebound
                conn.close()

        with tempfile.TemporaryDirectory() as keydir:
            os.environ['GUARDIANAI_DATA_DIR'] = keydir
            with tempfile.TemporaryDirectory() as td:
                path = os.path.join(td, 'pending-event.db')
                conn = init_database(path)
                store = _chain_highwater_store()
                with warnings.catch_warnings():
                    warnings.simplefilter('ignore')
                    with store_failure_patch(store):
                        audit_log(conn, 'general', 'first', 'row')
                conn.close()

                def failing_event_schema(hw):
                    raise dbm.sqlite3.OperationalError(
                        'simulated finalization failure')

                with warnings.catch_warnings(record=True) as caught:
                    warnings.simplefilter('always')
                    with mock.patch.object(
                            dbm, '_ensure_chain_highwater_reanchor_schema',
                            failing_event_schema):
                        conn = init_database(path)
                assert any('pending evidence remains' in str(w.message)
                           for w in caught), [str(w.message) for w in caught]
                v = verify_audit_chain(conn)
                assert v['ok'] is True, v
                assert v['highwater_trust_on_first_use_events'] == 0, v
                assert v['highwater_trust_on_first_use_latest'] is None, v
                assert v['highwater_trust_on_first_use_pending'] == 1, v
                assert v['highwater_trust_on_first_use_pending_invalid'] == 0, v
                latest = v['highwater_trust_on_first_use_pending_latest']
                assert latest is not None, v
                assert latest['finalized'] is False, latest
                assert latest['tip_id'] == 1, latest
                assert latest['row_count'] == 1, latest
                assert latest['at_startup'] is True, latest
                hw = sqlite3.connect(str(store))
                hw.execute(
                    "UPDATE chain_highwater_reanchor_pending "
                    "SET started_at = started_at || 'tampered'")
                hw.commit()
                hw.close()
                tampered = verify_audit_chain(conn)
                assert tampered['highwater_trust_on_first_use_pending'] == 0, tampered
                assert tampered['highwater_trust_on_first_use_pending_invalid'] == 1, tampered
                conn.close()

        with tempfile.TemporaryDirectory() as keydir:
            os.environ['GUARDIANAI_DATA_DIR'] = keydir
            with tempfile.TemporaryDirectory() as td:
                path = os.path.join(td, 'marker-pending-event.db')
                conn = init_database(path)
                marker = _chain_highwater_presence_marker(path)
                real_write_text = Path.write_text

                def failing_write_text(self, *args, **kwargs):
                    if self == marker:
                        raise OSError('simulated presence-marker write failure')
                    return real_write_text(self, *args, **kwargs)

                with warnings.catch_warnings():
                    warnings.simplefilter('ignore')
                    with mock.patch.object(Path, 'write_text', failing_write_text):
                        audit_log(conn, 'general', 'first', 'row')
                conn.close()

                def failing_event_schema(hw):
                    raise dbm.sqlite3.OperationalError(
                        'simulated finalization failure')

                with warnings.catch_warnings():
                    warnings.simplefilter('ignore')
                    with mock.patch.object(
                            dbm, '_ensure_chain_highwater_reanchor_schema',
                            failing_event_schema):
                        conn = init_database(path)
                v = verify_audit_chain(conn)
                assert v['ok'] is True, v
                assert v['highwater_trust_on_first_use_events'] == 0, v
                assert v['highwater_trust_on_first_use_pending'] == 1, v
                assert v['highwater_trust_on_first_use_pending_invalid'] == 0, v
                latest = v['highwater_trust_on_first_use_pending_latest']
                assert latest is not None, v
                assert latest['finalized'] is False, latest
                assert latest['tip_id'] == 1, latest
                assert latest['row_count'] == 1, latest
                assert latest['at_startup'] is True, latest
                conn.close()

        with tempfile.TemporaryDirectory() as keydir:
            os.environ['GUARDIANAI_DATA_DIR'] = keydir
            with tempfile.TemporaryDirectory() as td:
                conn = init_database(os.path.join(td, 'fresh.db'))
                audit_log(conn, 'general', 'ordinary first row', 'result')
                fresh = verify_audit_chain(conn)
                assert fresh['ok'] is True, fresh
                assert fresh['highwater_trust_on_first_use_binding_present'] is False, fresh
                assert fresh['highwater_trust_on_first_use_binding_valid'] is None, fresh
                assert fresh['highwater_trust_on_first_use_binding_mismatch'] is False, fresh
                assert fresh['highwater_trust_on_first_use_pending'] == 0, fresh
                conn.close()
    finally:
        if saved_data_dir is None:
            os.environ.pop('GUARDIANAI_DATA_DIR', None)
        else:
            os.environ['GUARDIANAI_DATA_DIR'] = saved_data_dir
""" + FOOTER,

    "reanchor_evidence_human_warnings": HEADER + """
def test():
    import json, sqlite3, subprocess, tempfile, warnings
    saved_data_dir = os.environ.get('GUARDIANAI_DATA_DIR')
    try:
        with tempfile.TemporaryDirectory() as td:
            os.environ['GUARDIANAI_DATA_DIR'] = td
            import guardian_ai.db as dbm
            from guardian_ai.db import (
                init_database, audit_log, verify_audit_chain,
                audit_chain_evidence_advisories,
                _chain_highwater_store, _chain_highwater_presence_marker,
                _chain_highwater_reanchor_pending_hmac,
                _ensure_chain_highwater_reanchor_pending_schema)

            assert audit_chain_evidence_advisories({
                'highwater_trust_on_first_use_binding_present': False,
                'highwater_trust_on_first_use_binding_valid': None,
                'highwater_trust_on_first_use_binding_mismatch': False,
                'highwater_trust_on_first_use_pending': 0,
                'highwater_trust_on_first_use_pending_invalid': 0,
                'highwater_trust_on_first_use_invalid': 0,
            }) == []

            conn = init_database()
            audit_log(conn, 'general', 'first request', 'first result')
            db_path = dbm._main_database_path(conn)
            head = conn.execute(
                'SELECT chain_hash FROM audit_logs ORDER BY id DESC LIMIT 1'
            ).fetchone()[0]
            marker = _chain_highwater_presence_marker(db_path)
            conn.close()
            marker.unlink()
            with warnings.catch_warnings():
                warnings.simplefilter('ignore')
                conn = init_database()
            clean = verify_audit_chain(conn)
            assert clean['ok'] is True, clean
            assert clean['highwater_trust_on_first_use_events'] == 1, clean
            assert clean['highwater_trust_on_first_use_binding_valid'] is True, clean

            store = _chain_highwater_store()
            hw = sqlite3.connect(str(store))
            hw.execute(
                "UPDATE chain_highwater_reanchor_event "
                "SET row_hmac = ? WHERE db_path = ?",
                ('0' * 64, db_path))
            _ensure_chain_highwater_reanchor_pending_schema(hw)
            started = '2026-12-09T00:00:00Z'
            pending_mac = _chain_highwater_reanchor_pending_hmac(
                db_path, started, 1, 1, head, True)
            hw.execute(
                'INSERT INTO chain_highwater_reanchor_pending '
                '(db_path, started_at, tip_id, row_count, head, at_startup, '
                'row_hmac) VALUES (?, ?, ?, ?, ?, ?, ?)',
                (db_path, started, 1, 1, head, 1, pending_mac))
            hw.commit()
            hw.close()

            v = verify_audit_chain(conn)
            assert v['ok'] is True, v
            assert v['highwater_trust_on_first_use_binding_mismatch'] is True, v
            assert v['highwater_trust_on_first_use_invalid'] == 1, v
            assert v['highwater_trust_on_first_use_pending'] == 1, v
            codes = {a['code'] for a in audit_chain_evidence_advisories(v)}
            assert {'binding_mismatch', 'event_invalid',
                    'pending_unfinalized'} <= codes, codes
            conn.close()

            src_dir = os.path.abspath(os.path.join(
                os.path.dirname(os.path.abspath(__file__)), '..'))
            main_py = os.path.join(src_dir, 'main.py')
            env = os.environ.copy()
            env['GUARDIANAI_DATA_DIR'] = td
            env['GUARDIANAI_LANG'] = 'en'
            cp = subprocess.run(
                [sys.executable, main_py, '--lang', 'en', 'verify'],
                env=env, capture_output=True, text=True, timeout=30)
            assert cp.returncode == 0, cp.stderr
            assert 'chain ok:' in cp.stdout, cp.stdout
            assert 'binding mismatch' in cp.stdout, cp.stdout
            assert 'unfinished high-water re-anchor finalization' in cp.stdout, cp.stdout
            assert 'invalid high-water re-anchor event' in cp.stdout, cp.stdout
            assert 'chain verdict unchanged' in cp.stdout, cp.stdout

            cpj = subprocess.run(
                [sys.executable, main_py, '--lang', 'en', 'verify', '--json'],
                env=env, capture_output=True, text=True, timeout=30)
            assert cpj.returncode == 0, cpj.stderr
            payload = json.loads(cpj.stdout)
            assert payload['ok'] is True, payload
            assert payload['highwater_trust_on_first_use_binding_mismatch'] is True, payload
            assert payload['highwater_trust_on_first_use_pending'] == 1, payload
            assert 'WARNING' not in cpj.stdout, cpj.stdout

            interactive = subprocess.run(
                [sys.executable, main_py, '--lang', 'en'],
                env=env, input='', capture_output=True, text=True, timeout=30)
            assert interactive.returncode == 0, interactive.stderr
            assert 'binding mismatch' in interactive.stdout, interactive.stdout
            assert 'unfinished high-water re-anchor finalization' in interactive.stdout, interactive.stdout

            st = subprocess.run(
                [sys.executable, main_py, '--lang', 'en', 'status'],
                env=env, capture_output=True, text=True, timeout=30)
            assert st.returncode == 0, st.stderr
            assert 'binding mismatch' in st.stdout, st.stdout
            assert 'unfinished high-water re-anchor finalization' in st.stdout, st.stdout

            dr = subprocess.run(
                [sys.executable, main_py, '--lang', 'en', 'doctor'],
                env=env, capture_output=True, text=True, timeout=30)
            assert dr.returncode == 0, dr.stderr
            assert 're-anchor evidence warning' in dr.stdout, dr.stdout

            from guardian_ai import webui
            webui._chain_verify_cache = {'scope': None, 'result': None}
            conn2 = sqlite3.connect(db_path)
            class E:
                llm = None
            status = webui._status_payload(conn2, E())
            conn2.close()
            advisory_codes = {a['code'] for a in
                              status['chain']['evidence_advisories']}
            assert {'binding_mismatch', 'event_invalid',
                    'pending_unfinalized'} <= advisory_codes, status
            assert status['chain']['ok'] is True, status
            assert status['chain'][
                'highwater_trust_on_first_use_binding_mismatch'] is True, status
            assert 'evidenceWarn' in webui._HTML
            assert 'evidenceNotes(chain)' in webui._HTML
            assert 'evidenceNotes(v)' in webui._HTML
            assert 'c.warnings' in webui._HTML

            from guardian_ai.compliance import doctor_checks
            conn3 = sqlite3.connect(db_path)
            checks = doctor_checks(conn3, E())
            conn3.close()
            chain_check = next(c for c in checks if c['name'] == 'chain tip')
            assert chain_check['ok'] is True, chain_check
            assert {'binding_mismatch', 'event_invalid',
                    'pending_unfinalized'} <= {
                        a['code'] for a in chain_check['warnings']}, chain_check
    finally:
        if saved_data_dir is None:
            os.environ.pop('GUARDIANAI_DATA_DIR', None)
        else:
            os.environ['GUARDIANAI_DATA_DIR'] = saved_data_dir
""" + FOOTER,

    "binding_activation_downgrade_warning": HEADER + """
def test():
    import json, os, sqlite3, subprocess, sys, tempfile, warnings
    from contextlib import nullcontext
    from pathlib import Path
    from unittest import mock

    saved_data_dir = os.environ.get('GUARDIANAI_DATA_DIR')
    try:
        with tempfile.TemporaryDirectory() as root:
            os.environ['GUARDIANAI_DATA_DIR'] = os.path.join(
                root, 'keys-initial')
            import guardian_ai.db as dbm
            from guardian_ai.db import (
                init_database, audit_log, verify_audit_chain,
                audit_chain_evidence_advisories, _chain_highwater_store,
                _chain_highwater_presence_marker,
                _chain_highwater_binding_activation_hmac)

            def make_bound(path, patch_activation=False):
                conn = init_database(path)
                with warnings.catch_warnings():
                    warnings.simplefilter('ignore')
                    audit_log(conn, 'general', 'first request', 'first result')
                db_path = str(Path(path).resolve())
                marker = _chain_highwater_presence_marker(db_path)
                conn.close()
                marker.unlink()
                patcher = (mock.patch.object(
                    dbm, '_write_chain_highwater_binding_activation',
                    lambda *args, **kwargs: 0)
                    if patch_activation else nullcontext())
                with warnings.catch_warnings():
                    warnings.simplefilter('ignore')
                    with patcher:
                        conn = init_database(path)
                return conn, db_path

            def drop_binding_schema(store):
                hw = sqlite3.connect(str(store))
                for col in ('reanchor_event_chain_count',
                            'reanchor_event_chain_head',
                            'reanchor_event_chain_hmac'):
                    hw.execute(
                        f'ALTER TABLE chain_highwater DROP COLUMN {col}')
                hw.execute(
                    'DROP TABLE IF EXISTS chain_highwater_reanchor_pending')
                hw.commit()
                hw.close()

            # normal: activation evidence exists and the current binding is valid
            normal_keys = os.path.join(root, 'keys-normal')
            os.makedirs(normal_keys, exist_ok=True)
            os.environ['GUARDIANAI_DATA_DIR'] = normal_keys
            normal_path = os.path.join(normal_keys, 'shield_ai.db')
            conn, db_path = make_bound(normal_path)
            store = _chain_highwater_store()
            hw = sqlite3.connect(str(store))
            record = hw.execute(
                'SELECT observed_at, event_count, event_head, binding_hmac, '
                'row_hmac FROM chain_highwater_binding_activation '
                'WHERE db_path = ?', (db_path,)).fetchone()
            binding = hw.execute(
                'SELECT reanchor_event_chain_count, '
                'reanchor_event_chain_head, reanchor_event_chain_hmac '
                'FROM chain_highwater WHERE db_path = ?',
                (db_path,)).fetchone()
            hw.close()
            assert record is not None
            observed_at, event_count, event_head, binding_hmac, row_mac = record
            assert binding is not None
            assert event_count == binding[0] == 1, (record, binding)
            assert event_head == binding[1], (record, binding)
            assert binding_hmac == binding[2], (record, binding)
            assert row_mac == _chain_highwater_binding_activation_hmac(
                db_path, observed_at, event_count, event_head, binding_hmac)
            first_activation_record = record

            # A later re-anchor may advance the binding, but the insert-once
            # activation fact is monotone and is not rewritten downwards or
            # replaced merely because a newer binding exists.
            conn.close()
            _chain_highwater_presence_marker(db_path).unlink()
            with warnings.catch_warnings():
                warnings.simplefilter('ignore')
                conn = init_database(normal_path)
            hw = sqlite3.connect(str(store))
            later_record = hw.execute(
                'SELECT observed_at, event_count, event_head, binding_hmac, '
                'row_hmac FROM chain_highwater_binding_activation '
                'WHERE db_path = ?', (db_path,)).fetchone()
            hw.close()
            assert later_record == first_activation_record, (
                later_record, first_activation_record)

            normal = verify_audit_chain(conn)
            assert normal['ok'] is True, normal
            assert normal['highwater_trust_on_first_use_binding_valid'] is True, normal
            assert normal['highwater_trust_on_first_use_binding_activation_present'] is True, normal
            assert normal['highwater_trust_on_first_use_binding_activation_valid'] is True, normal
            assert normal['highwater_trust_on_first_use_binding_activation_missing_binding'] is False, normal
            first_observation = normal['highwater_trust_on_first_use_binding_activation_first_observation']
            assert first_observation['observed_at'] == observed_at, first_observation
            assert first_observation['positive_evidence_only'] is True, first_observation
            assert first_observation['absence_of_this_evidence_does_not_disprove_downgrade'] is True, first_observation
            assert audit_chain_evidence_advisories(normal) == [], normal

            # guardian41-style legacy state: unbound event evidence and no
            # activation record. This must stay warning-free for compatibility.
            legacy_keys = os.path.join(root, 'keys-legacy')
            os.environ['GUARDIANAI_DATA_DIR'] = legacy_keys
            legacy_path = os.path.join(root, 'legacy41-like.db')
            legacy_conn, legacy_db = make_bound(
                legacy_path, patch_activation=True)
            legacy_store = _chain_highwater_store()
            drop_binding_schema(legacy_store)
            legacy = verify_audit_chain(legacy_conn)
            assert legacy['ok'] is True, legacy
            assert legacy['highwater_trust_on_first_use_binding_present'] is False, legacy
            assert legacy['highwater_trust_on_first_use_binding_activation_present'] is False, legacy
            assert legacy['highwater_trust_on_first_use_binding_activation_missing_binding'] is False, legacy
            assert audit_chain_evidence_advisories(legacy) == [], legacy
            legacy_conn.close()

            # guardian42/43-style artifact: valid binding but no activation
            # record yet. The next write-path startup observes the valid
            # binding and backfills only the positive activation fact.
            backfill_keys = os.path.join(root, 'keys-backfill')
            os.environ['GUARDIANAI_DATA_DIR'] = backfill_keys
            backfill_path = os.path.join(root, 'guardian42-like.db')
            back_conn, back_db = make_bound(
                backfill_path, patch_activation=True)
            before_backfill = verify_audit_chain(back_conn)
            assert before_backfill['highwater_trust_on_first_use_binding_valid'] is True, before_backfill
            assert before_backfill['highwater_trust_on_first_use_binding_activation_present'] is False, before_backfill
            back_conn.close()
            with warnings.catch_warnings():
                warnings.simplefilter('ignore')
                back_conn = init_database(backfill_path)
            after_backfill = verify_audit_chain(back_conn)
            assert after_backfill['highwater_trust_on_first_use_binding_activation_present'] is True, after_backfill
            assert after_backfill['highwater_trust_on_first_use_binding_activation_valid'] is True, after_backfill
            assert after_backfill['highwater_trust_on_first_use_binding_activation_missing_binding'] is False, after_backfill
            assert audit_chain_evidence_advisories(after_backfill) == [], after_backfill
            back_conn.close()

            order_keys = os.path.join(root, 'keys-order')
            os.environ['GUARDIANAI_DATA_DIR'] = order_keys
            order_path = os.path.join(root, 'guardian42-order.db')
            order_conn, order_db = make_bound(
                order_path, patch_activation=True)
            order_store = _chain_highwater_store()
            order_conn.close()
            original_record_highwater = dbm._record_chain_highwater

            def mutate_after_highwater(*args, **kwargs):
                recorded = original_record_highwater(*args, **kwargs)
                drop_binding_schema(order_store)
                return recorded

            with warnings.catch_warnings():
                warnings.simplefilter('ignore')
                with mock.patch.object(
                        dbm, '_record_chain_highwater',
                        side_effect=mutate_after_highwater):
                    order_conn = init_database(order_path)
            ordered = verify_audit_chain(order_conn)
            assert ordered['highwater_trust_on_first_use_binding_activation_present'] is True, ordered
            assert ordered['highwater_trust_on_first_use_binding_activation_valid'] is True, ordered
            assert ordered['highwater_trust_on_first_use_binding_activation_missing_binding'] is True, ordered
            assert 'binding_missing_after_activation' in {
                a['code'] for a in audit_chain_evidence_advisories(ordered)}, ordered
            order_conn.close()

            # downgrade probe: activation evidence remains, but the binding
            # schema is legacy-like. The additive warning now distinguishes
            # this from the never-activated legacy state above.
            os.environ['GUARDIANAI_DATA_DIR'] = normal_keys
            drop_binding_schema(store)
            downgraded = verify_audit_chain(conn)
            assert downgraded['ok'] is True, downgraded
            assert downgraded['highwater_trust_on_first_use_binding_present'] is False, downgraded
            assert downgraded['highwater_trust_on_first_use_binding_valid'] is None, downgraded
            assert downgraded['highwater_trust_on_first_use_binding_activation_present'] is True, downgraded
            assert downgraded['highwater_trust_on_first_use_binding_activation_valid'] is True, downgraded
            assert downgraded['highwater_trust_on_first_use_binding_activation_missing_binding'] is True, downgraded
            codes = {a['code'] for a in
                     audit_chain_evidence_advisories(downgraded)}
            assert codes == {'binding_missing_after_activation'}, codes

            from guardian_ai import webui
            webui._chain_verify_cache = {'scope': None, 'result': None}
            class E:
                llm = None
            status = webui._status_payload(conn, E())
            status_codes = {a['code'] for a in
                            status['chain']['evidence_advisories']}
            assert 'binding_missing_after_activation' in status_codes, status
            assert status['chain'][
                'highwater_trust_on_first_use_binding_activation_missing_binding'] is True, status
            assert 'binding_missing_after_activation' in webui._HTML
            assert 'evBindingMissing' in webui._HTML
            conn.close()

            src_dir = os.path.abspath(os.path.join(
                os.path.dirname(os.path.abspath(__file__)), '..'))
            main_py = os.path.join(src_dir, 'main.py')
            env = os.environ.copy()
            env['GUARDIANAI_DATA_DIR'] = normal_keys
            env['GUARDIANAI_LANG'] = 'en'
            cp = subprocess.run(
                [sys.executable, main_py, '--lang', 'en', 'verify'],
                env=env, capture_output=True, text=True, timeout=30)
            assert cp.returncode == 0, cp.stderr
            assert 'binding was activated but is absent' in cp.stdout, cp.stdout
            assert 'does not prove there was no downgrade' in cp.stdout, cp.stdout
            assert 'chain verdict unchanged' in cp.stdout, cp.stdout
            cpj = subprocess.run(
                [sys.executable, main_py, '--lang', 'en', 'verify', '--json'],
                env=env, capture_output=True, text=True, timeout=30)
            assert cpj.returncode == 0, cpj.stderr
            payload = json.loads(cpj.stdout)
            assert payload['ok'] is True, payload
            assert payload[
                'highwater_trust_on_first_use_binding_activation_missing_binding'] is True, payload
            assert 'WARNING' not in cpj.stdout, cpj.stdout

            interactive = subprocess.run(
                [sys.executable, main_py, '--lang', 'en'],
                env=env, input='', capture_output=True, text=True, timeout=30)
            assert interactive.returncode == 0, interactive.stderr
            assert 'binding was activated but is absent' in interactive.stdout, interactive.stdout
            st = subprocess.run(
                [sys.executable, main_py, '--lang', 'en', 'status'],
                env=env, capture_output=True, text=True, timeout=30)
            assert st.returncode == 0, st.stderr
            assert 'binding was activated but is absent' in st.stdout, st.stdout
            dr = subprocess.run(
                [sys.executable, main_py, '--lang', 'en', 'doctor'],
                env=env, capture_output=True, text=True, timeout=30)
            assert dr.returncode == 0, dr.stderr
            assert 'binding_missing_after_activation' in dr.stdout, dr.stdout

            # A forged/tampered activation row is not used as positive proof;
            # it is itself an additive forensic warning.
            hw = sqlite3.connect(str(store))
            hw.execute(
                'UPDATE chain_highwater_binding_activation '
                'SET observed_at = observed_at || ? WHERE db_path = ?',
                ('-tampered', db_path))
            hw.commit()
            hw.close()
            conn = sqlite3.connect(normal_path)
            tampered = verify_audit_chain(conn)
            assert tampered['highwater_trust_on_first_use_binding_activation_invalid'] == 1, tampered
            assert tampered['highwater_trust_on_first_use_binding_activation_valid'] is False, tampered
            assert tampered['highwater_trust_on_first_use_binding_activation_missing_binding'] is False, tampered
            tampered_codes = {a['code'] for a in
                              audit_chain_evidence_advisories(tampered)}
            assert tampered_codes == {'binding_activation_invalid'}, tampered_codes

            # Positive-evidence limit: deleting the activation row makes the
            # final state indistinguishable from never-activated legacy state,
            # so the missing-binding warning honestly disappears.
            hw = sqlite3.connect(str(store))
            hw.execute(
                'DELETE FROM chain_highwater_binding_activation '
                'WHERE db_path = ?', (db_path,))
            hw.commit()
            hw.close()
            erased = verify_audit_chain(conn)
            assert erased['ok'] is True, erased
            assert erased['highwater_trust_on_first_use_binding_activation_present'] is False, erased
            assert erased['highwater_trust_on_first_use_binding_activation_missing_binding'] is False, erased
            assert audit_chain_evidence_advisories(erased) == [], erased
            conn.close()
    finally:
        if saved_data_dir is None:
            os.environ.pop('GUARDIANAI_DATA_DIR', None)
        else:
            os.environ['GUARDIANAI_DATA_DIR'] = saved_data_dir
""" + FOOTER,

    "chain_reanchored_id_gap": HEADER + """
def test():
    import tempfile
    from pathlib import Path
    from guardian_ai.db import init_database, audit_log, verify_audit_chain

    saved_data_dir = os.environ.get('GUARDIANAI_DATA_DIR')
    try:
        with tempfile.TemporaryDirectory() as keydir:
            os.environ['GUARDIANAI_DATA_DIR'] = keydir
            highwater = (Path(keydir) / '.shield_keys' /
                         'audit_chain_highwater.db')

            with tempfile.TemporaryDirectory() as td:
                path = os.path.join(td, 'reanchored.db')
                conn = init_database(path)
                for i in range(4):
                    audit_log(conn, 'general', f'req{i}', f'res{i}')
                assert highwater.exists()
                highwater.unlink()
                conn.execute('DROP TRIGGER IF EXISTS audit_no_delete')
                conn.execute('DELETE FROM audit_logs WHERE id IN (3, 4)')
                conn.commit()
                audit_log(conn, 'general', 'post-delete', 'result')
                ids = [r[0] for r in conn.execute(
                    'SELECT id FROM audit_logs ORDER BY id').fetchall()]
                assert ids == [1, 2, 5], ids
                conn.close()

                conn = init_database(path)
                v = verify_audit_chain(conn)
                assert v['ok'] is False, v
                assert v['broken_at'] == 3, v
                assert v['missing_audit_rows'] == 2, v
                assert 'missing from the id sequence' in v['reason'], v
                conn.close()

            with tempfile.TemporaryDirectory() as td:
                path = os.path.join(td, 'empty-replay.db')
                conn = init_database(path)
                empty_state = conn.execute(
                    'SELECT row_count, head, state_hmac FROM chain_state '
                    'WHERE id=1').fetchone()
                for i in range(2):
                    audit_log(conn, 'general', f'req{i}', f'res{i}')
                if highwater.exists():
                    highwater.unlink()
                conn.execute('DROP TRIGGER IF EXISTS audit_no_delete')
                conn.execute('DELETE FROM audit_logs')
                conn.execute(
                    'UPDATE chain_state SET row_count=?, head=?, state_hmac=? '
                    'WHERE id=1', empty_state)
                conn.commit()
                v = verify_audit_chain(conn)
                assert v['ok'] is False, v
                assert v['broken_at'] == 1, v
                assert v['missing_audit_rows'] == 2, v
                assert 'missing from the id sequence' in v['reason'], v
                conn.close()
    finally:
        if saved_data_dir is None:
            os.environ.pop('GUARDIANAI_DATA_DIR', None)
        else:
            os.environ['GUARDIANAI_DATA_DIR'] = saved_data_dir
""" + FOOTER,

    "restore_overwrite_fork_highwater": HEADER + """
def test():
    import shutil, tempfile
    from guardian_ai.db import (init_database, audit_log, backup_database,
                                verify_audit_chain)

    saved_data_dir = os.environ.get('GUARDIANAI_DATA_DIR')
    try:
        with tempfile.TemporaryDirectory() as keydir:
            os.environ['GUARDIANAI_DATA_DIR'] = keydir
            with tempfile.TemporaryDirectory() as td:
                live_path = os.path.join(td, 'restore-overwrite.db')
                live = init_database(live_path)
                audit_log(live, 'general', 'original-1', 'result-1')
                backup = backup_database(live, out_dir=td)
                audit_log(live, 'general', 'original-2', 'result-2')
                audit_log(live, 'general', 'original-3', 'result-3')
                live.close()

                shutil.copyfile(backup, live_path)
                restored = init_database(live_path)
                audit_log(restored, 'general', 'fork-2', 'result-f2')
                audit_log(restored, 'general', 'fork-3', 'result-f3')
                at_anchor = verify_audit_chain(restored)
                assert at_anchor['ok'] is False, at_anchor
                assert at_anchor['rollback_detected'] is True, at_anchor

                audit_log(restored, 'general', 'fork-4', 'result-f4')
                beyond_anchor = verify_audit_chain(restored)
                assert beyond_anchor['ok'] is False, beyond_anchor
                assert beyond_anchor['rollback_detected'] is True, beyond_anchor
                assert beyond_anchor['highwater_tip_id'] == 3, beyond_anchor
                assert 'missing or replaced' in beyond_anchor['reason'], beyond_anchor
                requests = [r[0] for r in restored.execute(
                    'SELECT request FROM audit_logs ORDER BY id').fetchall()]
                assert requests == ['original-1', 'fork-2', 'fork-3', 'fork-4']
                restored.close()
    finally:
        if saved_data_dir is None:
            os.environ.pop('GUARDIANAI_DATA_DIR', None)
        else:
            os.environ['GUARDIANAI_DATA_DIR'] = saved_data_dir
""" + FOOTER,

    "chain_highwater_audit_key_rotation": HEADER + """
def test():
    import base64, shutil, sqlite3, tempfile
    from pathlib import Path
    from guardian_ai.db import (init_database, audit_log, verify_audit_chain,
                                _legacy_chain_highwater_hmac)

    names = ('GUARDIANAI_KEY_AUDIT_CHAIN', 'SHIELDAI_KEY_AUDIT_CHAIN',
             'GUARDIANAI_KEY', 'SHIELDAI_KEY', 'GUARDIANAI_DATA_DIR')
    saved = {k: os.environ.pop(k, None) for k in names}
    try:
        with tempfile.TemporaryDirectory() as keydir:
            os.environ['GUARDIANAI_DATA_DIR'] = keydir

            def use_shared_key(fill):
                os.environ['GUARDIANAI_KEY'] = base64.b64encode(
                    fill * 32).decode()

            with tempfile.TemporaryDirectory() as td:
                live_path = os.path.join(td, 'rotation-highwater.db')
                pre_rotation = os.path.join(td, 'pre-rotation-copy.db')

                use_shared_key(b'A')
                conn = init_database(live_path)
                audit_log(conn, 'general', 'pre-rotation-1', 'result-1')
                audit_log(conn, 'general', 'pre-rotation-2', 'result-2')
                assert verify_audit_chain(conn)['ok'] is True
                state = conn.execute(
                    'SELECT row_count, head FROM chain_state WHERE id=1'
                ).fetchone()
                conn.close()
                shutil.copyfile(live_path, pre_rotation)

                key_dir = Path(keydir) / '.shield_keys'
                store = key_dir / 'audit_chain_highwater.db'
                resolved_live = str(Path(live_path).resolve())
                for artifact in (store,
                                 key_dir / 'audit_chain_highwater.key',
                                 key_dir / 'audit_chain_highwater_v2'):
                    if artifact.exists():
                        artifact.unlink()
                hw = sqlite3.connect(str(store))
                hw.execute(
                    'CREATE TABLE chain_highwater ('
                    'db_path TEXT PRIMARY KEY, tip_id INTEGER NOT NULL, '
                    'row_count INTEGER NOT NULL, head TEXT NOT NULL, '
                    'row_hmac TEXT NOT NULL)')
                hw.execute(
                    'INSERT INTO chain_highwater VALUES (?, ?, ?, ?, ?)',
                    (resolved_live, 2, state[0], state[1],
                     _legacy_chain_highwater_hmac(
                         resolved_live, 2, state[0], state[1])))
                hw.commit()
                hw.close()

                conn = init_database(live_path)
                assert verify_audit_chain(conn)['ok'] is True
                conn.close()

                use_shared_key(b'B')
                conn = init_database(live_path)
                audit_log(conn, 'general', 'post-rotation', 'result-3')
                post_rotation = verify_audit_chain(conn)
                assert post_rotation['ok'] is False, post_rotation
                assert post_rotation['broken_at'] == 1, post_rotation
                conn.close()

                hw = sqlite3.connect(str(store))
                row = hw.execute(
                    'SELECT tip_id, row_count, mac_version '
                    'FROM chain_highwater WHERE db_path = ?',
                    (resolved_live,)).fetchone()
                hw.close()
                assert row == (3, 3, 2), row

                shutil.copyfile(pre_rotation, live_path)
                use_shared_key(b'A')
                conn = init_database(live_path)
                rolled_back = verify_audit_chain(conn)
                assert rolled_back['ok'] is False, rolled_back
                assert rolled_back['rollback_detected'] is True, rolled_back
                assert rolled_back['highwater_tip_id'] == 3, rolled_back
                assert 'high-water mark' in rolled_back['reason'], rolled_back
                conn.close()
    finally:
        for k in names:
            os.environ.pop(k, None)
        for k, v in saved.items():
            if v is not None:
                os.environ[k] = v
""" + FOOTER,

    "chain_highwater_v1_downgrade_rejected": HEADER + """
def test():
    import base64, shutil, sqlite3, tempfile
    from pathlib import Path
    from guardian_ai.db import (init_database, audit_log, verify_audit_chain,
                                _legacy_chain_highwater_hmac)

    names = ('GUARDIANAI_KEY_AUDIT_CHAIN', 'SHIELDAI_KEY_AUDIT_CHAIN',
             'GUARDIANAI_KEY', 'SHIELDAI_KEY', 'GUARDIANAI_DATA_DIR')
    saved = {k: os.environ.pop(k, None) for k in names}
    try:
        with tempfile.TemporaryDirectory() as keydir:
            os.environ['GUARDIANAI_DATA_DIR'] = keydir

            def use_shared_key(fill):
                os.environ['GUARDIANAI_KEY'] = base64.b64encode(
                    fill * 32).decode()

            with tempfile.TemporaryDirectory() as td:
                live_path = os.path.join(td, 'downgrade-highwater.db')
                pre_rotation = os.path.join(td, 'pre-rotation-copy.db')

                use_shared_key(b'A')
                conn = init_database(live_path)
                audit_log(conn, 'general', 'pre-rotation-1', 'result-1')
                audit_log(conn, 'general', 'pre-rotation-2', 'result-2')
                state = conn.execute(
                    'SELECT row_count, head FROM chain_state WHERE id=1'
                ).fetchone()
                conn.close()
                shutil.copyfile(live_path, pre_rotation)

                use_shared_key(b'B')
                conn = init_database(live_path)
                audit_log(conn, 'general', 'post-rotation', 'result-3')
                conn.close()

                shutil.copyfile(pre_rotation, live_path)
                use_shared_key(b'A')
                conn = init_database(live_path)
                plain = verify_audit_chain(conn)
                assert plain['ok'] is False, plain
                assert plain['rollback_detected'] is True, plain
                assert plain['highwater_tip_id'] == 3, plain

                key_dir = Path(keydir) / '.shield_keys'
                store = key_dir / 'audit_chain_highwater.db'
                resolved_live = str(Path(live_path).resolve())
                forged_mac = _legacy_chain_highwater_hmac(
                    resolved_live, 2, state[0], state[1])
                hw = sqlite3.connect(str(store))
                hw.execute(
                    'UPDATE chain_highwater SET tip_id=?, row_count=?, '
                    'head=?, row_hmac=?, mac_version=1 WHERE db_path=?',
                    (2, state[0], state[1], forged_mac, resolved_live))
                assert hw.total_changes == 1
                hw.commit()
                hw.close()

                downgraded = verify_audit_chain(conn)
                assert downgraded['ok'] is False, downgraded
                assert downgraded['highwater_anchor'] is True, downgraded
                assert downgraded['key_mismatch_possible'] is True, downgraded
                assert 'high-water signature invalid' in (
                    downgraded['reason']), downgraded

                store.unlink()
                hw = sqlite3.connect(str(store))
                hw.execute(
                    'CREATE TABLE chain_highwater ('
                    'db_path TEXT PRIMARY KEY, tip_id INTEGER NOT NULL, '
                    'row_count INTEGER NOT NULL, head TEXT NOT NULL, '
                    'row_hmac TEXT NOT NULL)')
                hw.execute(
                    'INSERT INTO chain_highwater VALUES (?, ?, ?, ?, ?)',
                    (resolved_live, 2, state[0], state[1], forged_mac))
                hw.commit()
                hw.close()
                replaced = verify_audit_chain(conn)
                assert replaced['ok'] is False, replaced
                assert replaced['key_mismatch_possible'] is True, replaced
                assert 'high-water signature invalid' in (
                    replaced['reason']), replaced
                conn.close()
    finally:
        for k in names:
            os.environ.pop(k, None)
        for k, v in saved.items():
            if v is not None:
                os.environ[k] = v
""" + FOOTER,

    "work_signing_boundary_reinsert": HEADER + """
def test():
    import os, tempfile
    names = ('GUARDIANAI_KEY_AUDIT_CHAIN', 'SHIELDAI_KEY_AUDIT_CHAIN',
             'GUARDIANAI_KEY', 'SHIELDAI_KEY', 'GUARDIANAI_DATA_DIR')
    saved = {k: os.environ.pop(k, None) for k in names}
    try:
        with tempfile.TemporaryDirectory() as td:
            os.environ['GUARDIANAI_DATA_DIR'] = td
            from guardian_ai.db import (init_database, audit_log, record_tasks,
                                        verify_audit_chain, _forged_rows,
                                        _legacy_row_hmac)

            conn = init_database(os.path.join(td, 'signed.db'))
            entry_id = audit_log(conn, 'general', 'boundary probe', 'result')
            record_tasks(conn, 'general', 'simple',
                         [{'type': 'think', 'description': 'legitimate step'}],
                         [{'step': 'think', 'status': 'ok'}],
                         audit_entry_id=entry_id)
            clean = verify_audit_chain(conn)
            assert clean['ok'] is True and clean['forged_tasks'] == 0, clean
            assert clean['work_signature_v2_rows'] == 2, clean
            assert clean['work_signature_legacy_rows'] == 0, clean

            for trig in ('tasks_no_update', 'tasks_no_delete',
                         'queue_no_update', 'queue_no_delete'):
                conn.execute(f'DROP TRIGGER IF EXISTS {trig}')
            conn.execute('DELETE FROM task_queue')
            conn.execute('DELETE FROM tasks')
            conn.execute(
                'INSERT INTO tasks (id, agent, priority, description, '
                'audit_entry_id, row_hmac) VALUES (?, ?, ?, ?, ?, NULL)',
                (1, 'general', 'medium', 'forged replacement step', entry_id))
            conn.execute(
                'INSERT INTO task_queue (id, task_id, agent, status, priority, '
                'row_hmac) VALUES (?, ?, ?, ?, ?, NULL)',
                (1, 1, 'general', 'done', 'medium'))
            conn.commit()
            conn.executescript('''
            CREATE TRIGGER IF NOT EXISTS queue_no_update
            BEFORE UPDATE ON task_queue
            BEGIN SELECT RAISE(ABORT, 'task_queue is append-only'); END;
            CREATE TRIGGER IF NOT EXISTS queue_no_delete
            BEFORE DELETE ON task_queue
            BEGIN SELECT RAISE(ABORT, 'task_queue is append-only'); END;
            CREATE TRIGGER IF NOT EXISTS tasks_no_update
            BEFORE UPDATE ON tasks
            BEGIN SELECT RAISE(ABORT, 'tasks is append-only'); END;
            CREATE TRIGGER IF NOT EXISTS tasks_no_delete
            BEFORE DELETE ON tasks
            BEGIN SELECT RAISE(ABORT, 'tasks is append-only'); END;
            ''')
            forged = verify_audit_chain(conn)
            assert forged['ok'] is False, forged
            assert forged['forged_tasks'] == 2, forged
            assert forged['triggers_missing'] == [], forged
            rows = _forged_rows(conn)
            unsigned = {(r.get('table'), r.get('id'), r.get('reason'))
                        for r in rows}
            assert ('tasks', 1, 'unsigned insert') in unsigned, rows
            assert ('task_queue', 1, 'unsigned insert') in unsigned, rows
            conn.close()

            # A signature copied verbatim onto a new row is still a forged
            # INSERT: the attacker does not need the key when the row id is
            # outside the MAC input. INSERT itself is allowed by the
            # append-only triggers, so this probe needs no trigger removal.
            replay = init_database(os.path.join(td, 'replay.db'))
            entry_id = audit_log(replay, 'general', 'replay probe', 'result')
            record_tasks(replay, 'general', 'simple',
                         [{'type': 'think', 'description': 'signed original'}],
                         [{'step': 'think', 'status': 'ok'}],
                         audit_entry_id=entry_id)
            original = replay.execute(
                'SELECT task_id, agent, status, priority, row_hmac '
                'FROM task_queue WHERE id = 1').fetchone()
            replay.execute(
                'INSERT INTO task_queue (task_id, agent, status, priority, '
                'row_hmac) VALUES (?, ?, ?, ?, ?)', original)
            replay.commit()
            copied = verify_audit_chain(replay)
            assert copied['ok'] is False, copied
            assert copied['forged_tasks'] == 1, copied
            assert copied['work_signature_v2_rows'] == 2, copied
            assert copied['work_signature_legacy_rows'] == 0, copied
            rows = _forged_rows(replay)
            assert any(r.get('table') == 'task_queue' and r.get('id') == 2
                       and r.get('reason') == 'invalid signature'
                       for r in rows), rows
            replay.close()

            # Positive control: rows signed by the historical pipe-joined
            # writer remain readable. Rejecting them would turn upgrade
            # into a false forgery report for every existing install.
            old_signed = init_database(os.path.join(td, 'old-signed.db'))
            entry_id = audit_log(old_signed, 'general', 'old signed rows', 'result')
            old_task_sig = _legacy_row_hmac(
                'general', 'medium', 'historical signed step', entry_id)
            old_signed.execute(
                'INSERT INTO tasks (id, agent, priority, description, '
                'audit_entry_id, row_hmac) VALUES (?, ?, ?, ?, ?, ?)',
                (1, 'general', 'medium', 'historical signed step', entry_id,
                 old_task_sig))
            old_queue_sig = _legacy_row_hmac(
                1, 'general', 'done', 'medium')
            old_signed.execute(
                'INSERT INTO task_queue (id, task_id, agent, status, priority, '
                'row_hmac) VALUES (?, ?, ?, ?, ?, ?)',
                (1, 1, 'general', 'done', 'medium', old_queue_sig))
            old_signed.commit()
            old_verify = verify_audit_chain(old_signed)
            assert old_verify['ok'] is True, old_verify
            assert old_verify['forged_tasks'] == 0, old_verify
            assert old_verify['work_signature_legacy_rows'] == 2, old_verify
            assert old_verify['work_signature_v2_rows'] == 0, old_verify

            # Positive regression: the historical writer could legitimately
            # emit identical legacy tasks signatures. Within one request,
            # agent/priority/audit_entry_id are shared, and two same-type
            # steps without descriptions both fall back to the step type as
            # their description. The corresponding queue rows still have
            # distinct signatures because their input includes the task id.
            legitimate = init_database(os.path.join(td, 'legitimate-legacy.db'))
            entry_id = audit_log(legitimate, 'general',
                                 'two unlabeled think steps', 'result')
            task_sigs, queue_sigs = [], []
            for expected_task_id in (1, 2):
                task_sig = _legacy_row_hmac(
                    'general', 'medium', 'think', entry_id)
                cur = legitimate.execute(
                    'INSERT INTO tasks (agent, priority, description, '
                    'audit_entry_id, row_hmac) VALUES (?, ?, ?, ?, ?)',
                    ('general', 'medium', 'think', entry_id, task_sig))
                task_id = cur.lastrowid
                assert task_id == expected_task_id, (task_id, expected_task_id)
                queue_sig = _legacy_row_hmac(
                    task_id, 'general', 'done', 'medium')
                legitimate.execute(
                    'INSERT INTO task_queue (task_id, agent, status, priority, '
                    'row_hmac) VALUES (?, ?, ?, ?, ?)',
                    (task_id, 'general', 'done', 'medium', queue_sig))
                task_sigs.append(task_sig)
                queue_sigs.append(queue_sig)
            legitimate.commit()
            assert len(set(task_sigs)) == 1, task_sigs
            assert len(set(queue_sigs)) == 2, queue_sigs
            legitimate_verify = verify_audit_chain(legitimate)
            assert legitimate_verify['ok'] is True, legitimate_verify
            assert legitimate_verify['forged_tasks'] == 0, legitimate_verify
            legacy_rows = legitimate_verify['work_signature_legacy_rows']
            replayed_rows = legitimate_verify['work_signature_replayed_rows']
            assert legacy_rows == 4, legitimate_verify
            assert replayed_rows == 0, legitimate_verify
            assert _forged_rows(legitimate) == [], _forged_rows(legitimate)
            legitimate.close()

            # The same verbatim-copy probe must also fail for task_queue rows
            # left in the legacy format. Legacy MACs cannot bind the row id,
            # but their input does contain the distinct referenced task id,
            # so a duplicate queue signature is decisive evidence of replay.
            old_queue_row = old_signed.execute(
                'SELECT task_id, agent, status, priority, row_hmac '
                'FROM task_queue WHERE id = 1').fetchone()
            old_signed.execute(
                'INSERT INTO task_queue (task_id, agent, status, priority, '
                'row_hmac) VALUES (?, ?, ?, ?, ?)', old_queue_row)
            old_signed.commit()
            old_replay = verify_audit_chain(old_signed)
            assert old_replay['ok'] is False, old_replay
            assert old_replay['forged_tasks'] == 1, old_replay
            assert old_replay['work_signature_replayed_rows'] == 1, old_replay
            rows = _forged_rows(old_signed)
            assert any(r.get('table') == 'task_queue' and r.get('id') == 2
                       and r.get('reason') == 'duplicate signature'
                       for r in rows), rows
            old_signed.close()

            legacy = init_database(os.path.join(td, 'legacy.db'))
            legacy.execute(
                'INSERT INTO tasks (id, agent, priority, description, '
                'audit_entry_id, row_hmac) VALUES (1, ?, ?, ?, NULL, NULL)',
                ('general', 'medium', 'legacy unsigned task'))
            legacy.execute(
                'INSERT INTO task_queue (id, task_id, agent, status, priority, '
                'row_hmac) VALUES (1, 1, ?, ?, ?, NULL)',
                ('general', 'done', 'medium'))
            legacy.commit()
            entry_id = audit_log(legacy, 'general', 'legacy boundary', 'result')
            record_tasks(legacy, 'general', 'simple',
                         [{'type': 'think', 'description': 'first signed step'}],
                         [{'step': 'think', 'status': 'ok'}],
                         audit_entry_id=entry_id)
            clean_legacy = verify_audit_chain(legacy)
            assert clean_legacy['ok'] is True, clean_legacy
            assert clean_legacy['forged_tasks'] == 0, clean_legacy

            legacy.execute(
                'INSERT INTO tasks (id, agent, priority, description, '
                'audit_entry_id, row_hmac) VALUES (-100, ?, ?, ?, NULL, NULL)',
                ('general', 'medium', 'forged low-id insert'))
            legacy.commit()
            low_id = verify_audit_chain(legacy)
            assert low_id['ok'] is False, low_id
            assert low_id['forged_tasks'] == 1, low_id
            assert any(r.get('reason') == 'legacy unsigned-row boundary changed'
                       for r in _forged_rows(legacy)), _forged_rows(legacy)
            legacy.close()
    finally:
        os.environ.pop('GUARDIANAI_DATA_DIR', None)
        for k, v in saved.items():
            if v is not None:
                os.environ[k] = v
""" + FOOTER,

    "work_record_plan_descriptions": HEADER + """
def test():
    import tempfile
    names = ('GUARDIANAI_KEY_AUDIT_CHAIN', 'SHIELDAI_KEY_AUDIT_CHAIN',
             'GUARDIANAI_KEY_AUDIT_CHAIN_HIGHWATER',
             'SHIELDAI_KEY_AUDIT_CHAIN_HIGHWATER',
             'GUARDIANAI_KEY', 'SHIELDAI_KEY', 'GUARDIANAI_DATA_DIR')
    saved = {k: os.environ.pop(k, None) for k in names}
    try:
        with tempfile.TemporaryDirectory() as td:
            os.environ['GUARDIANAI_DATA_DIR'] = td
            from guardian_ai.db import init_database, audit_log, record_tasks
            from guardian_ai.router import Router

            conn = init_database(os.path.join(td, 'work.db'))
            analysis = Router().analyze('server error investigation plan')
            entry_id = audit_log(conn, 'general', 'probe', 'result')
            record_tasks(conn, 'general', analysis['complexity'],
                         analysis['tasks'], [], audit_entry_id=entry_id)
            stored = [r[0] for r in conn.execute(
                'SELECT description FROM tasks ORDER BY id').fetchall()]
            expected = [step['desc'] for step in analysis['tasks']]
            assert stored == expected, (stored, expected)
            assert all(desc != step['type']
                       for desc, step in zip(stored, analysis['tasks']))
            conn.close()
    finally:
        os.environ.pop('GUARDIANAI_DATA_DIR', None)
        for k, v in saved.items():
            if v is not None:
                os.environ[k] = v
""" + FOOTER,

    "key_reinitialization_fail_closed": HEADER + """
def test():
    import tempfile
    from pathlib import Path
    names = ('GUARDIANAI_KEY_AUDIT_CHAIN', 'SHIELDAI_KEY_AUDIT_CHAIN',
             'GUARDIANAI_KEY_AUDIT_CHAIN_HIGHWATER',
             'SHIELDAI_KEY_AUDIT_CHAIN_HIGHWATER',
             'GUARDIANAI_KEY', 'SHIELDAI_KEY', 'GUARDIANAI_DATA_DIR')
    saved = {k: os.environ.pop(k, None) for k in names}
    try:
        from guardian_ai.db import init_database, audit_log, verify_audit_chain
        for service in ('audit_chain', 'audit_chain_highwater'):
            with tempfile.TemporaryDirectory() as td:
                os.environ['GUARDIANAI_DATA_DIR'] = td
                key_dir = Path(td) / '.shield_keys'
                key_dir.mkdir()
                (key_dir / f'{service}.key').write_bytes(b'short')
                conn = init_database(os.path.join(td, f'{service}.db'))
                audit_log(conn, 'general', 'post-rekey request', 'result')
                v = verify_audit_chain(conn)
                conn.close()
                assert v['ok'] is False, (service, v)
                assert v['key_reinitialized'] is True, (service, v)
                assert service in v['reinitialized_keys'], (service, v)
                assert 'continuity before the replacement cannot be verified' in v['reason'], (service, v)
    finally:
        os.environ.pop('GUARDIANAI_DATA_DIR', None)
        for k, v in saved.items():
            if v is not None:
                os.environ[k] = v
""" + FOOTER,

    "env_key_material_fail_closed": HEADER + """
def test():
    import tempfile
    names = ('GUARDIANAI_KEY_AUDIT_CHAIN', 'SHIELDAI_KEY_AUDIT_CHAIN',
             'GUARDIANAI_KEY_AUDIT_CHAIN_HIGHWATER',
             'SHIELDAI_KEY_AUDIT_CHAIN_HIGHWATER',
             'GUARDIANAI_KEY', 'SHIELDAI_KEY', 'GUARDIANAI_DATA_DIR')
    saved = {k: os.environ.pop(k, None) for k in names}
    try:
        with tempfile.TemporaryDirectory() as td:
            os.environ['GUARDIANAI_DATA_DIR'] = td
            from guardian_ai import kms
            from guardian_ai.db import init_database, audit_log, verify_audit_chain

            db_path = os.path.join(td, 'env-key.db')
            conn = init_database(db_path)
            audit_log(conn, 'general', 'file-key request', 'result')
            assert verify_audit_chain(conn)['ok'] is True
            conn.close()

            for env_name, service in (
                    ('GUARDIANAI_KEY_AUDIT_CHAIN', 'audit_chain'),
                    ('GUARDIANAI_KEY_AUDIT_CHAIN_HIGHWATER',
                     'audit_chain_highwater')):
                os.environ[env_name] = 'not-valid-key-material'
                conn = init_database(db_path)
                v = verify_audit_chain(conn)
                conn.close()
                assert v['ok'] is False, (env_name, v)
                assert v['key_configuration_error'] is True, (env_name, v)
                assert service in v['reason'], (env_name, v)
                os.environ.pop(env_name, None)

            hex_key = b'H' * 32
            os.environ['GUARDIANAI_KEY_AUDIT_CHAIN'] = hex_key.hex()
            assert kms.get_key('audit_chain') == hex_key
            hex_db = os.path.join(td, 'hex-key.db')
            conn = init_database(hex_db)
            audit_log(conn, 'general', 'hex-key request', 'result')
            v = verify_audit_chain(conn)
            conn.close()
            assert v['ok'] is True, v

            import json, subprocess
            os.environ['GUARDIANAI_KEY_AUDIT_CHAIN'] = 'not-valid-key-material'
            src_dir = os.path.abspath(os.path.join(
                os.path.dirname(os.path.abspath(__file__)), '..'))
            main_py = os.path.join(src_dir, 'main.py')
            with tempfile.TemporaryDirectory() as fresh:
                env = os.environ.copy()
                env['GUARDIANAI_DATA_DIR'] = fresh
                p = subprocess.run(
                    [sys.executable, main_py, 'verify', '--json'],
                    env=env, capture_output=True, text=True, timeout=30)
                assert p.returncode == 0, p.stderr
                payload = json.loads(p.stdout)
                assert payload['ok'] is False, payload
                assert payload['key_configuration_error'] is True, payload
                assert 'audit_chain' in payload['reason'], payload
    finally:
        os.environ.pop('GUARDIANAI_DATA_DIR', None)
        for k, v in saved.items():
            if v is not None:
                os.environ[k] = v
""" + FOOTER,

    "mcp_params": HEADER + """
def test():
    import io, json
    from guardian_ai.mcp_server import handle_message, serve

    # Non-object params are a protocol error, not a server-crashing
    # AttributeError.
    bad = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": "x"}
    resp = handle_message(bad)
    assert resp["id"] == 1
    assert resp["error"]["code"] == -32602
    assert "object" in resp["error"]["message"]

    # The malformed line must not kill serve(): the following ping is
    # still answered.
    ping = {"jsonrpc": "2.0", "id": 2, "method": "ping"}
    payload = (json.dumps(bad) + "\\n" + json.dumps(ping) + "\\n").encode()
    stdout = io.BytesIO()
    serve(io.BytesIO(payload), stdout)
    lines = [json.loads(line) for line in
             stdout.getvalue().decode().splitlines()]
    assert len(lines) == 2, lines
    assert lines[0]["id"] == 1 and lines[0]["error"]["code"] == -32602
    assert lines[1]["id"] == 2 and lines[1]["result"] == {}

    # An explicit non-object `arguments` value is invalid even when it is
    # falsy; treating null/[] as an omitted object silently changes the
    # request shape. (An omitted arguments member remains valid.)
    for bad_arguments in (None, [], False, 0, ''):
        resp = handle_message({
            "jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": {"name": "list_agents", "arguments": bad_arguments}})
        assert resp["error"]["code"] == -32602, (bad_arguments, resp)
    resp = handle_message({
        "jsonrpc": "2.0", "id": 4, "method": "tools/call",
        "params": {"name": "list_agents"}})
    assert "result" in resp, resp
""" + FOOTER,
}


def run_test_file(test_file: Path):
    """Run one generated test file; retry up to retry_count times."""
    for _ in range(CONFIG["retry_count"]):
        try:
            result = subprocess.run(
                [sys.executable, str(test_file)],
                capture_output=True, text=True,
                timeout=CONFIG["timeout"], cwd=str(ROOT_DIR))
            if result.returncode == 0:
                return "PASS", result.stdout.strip()
        except subprocess.TimeoutExpired:
            continue
        except OSError:
            continue
    return "FAIL", ""


def run_tests():
    TEST_DIR.mkdir(exist_ok=True)
    results = []
    for i, (name, source) in enumerate(TESTS.items()):
        test_file = TEST_DIR / f"test_{name}.py"
        test_file.write_text(source, encoding="utf-8")

        status, output = run_test_file(test_file)
        results.append({"file": test_file.name, "status": status})
        marker = "PASS" if status == "PASS" else "FAIL"
        print(f"[{i+1}/{len(TESTS)}] {test_file.name}: {marker}")
        if status == "FAIL":
            # rerun once to surface the error for debugging
            r = subprocess.run([sys.executable, str(test_file)],
                               capture_output=True, text=True,
                               timeout=CONFIG["timeout"], cwd=str(ROOT_DIR))
            print(r.stderr.strip() or r.stdout.strip())
    return results


def main():
    results = run_tests()
    total = len(results)
    passed = sum(1 for r in results if r["status"] == "PASS")

    print("\n" + "=" * 50)
    print(f"Total: {total}, Passed: {passed}, Failed: {total - passed}")
    print(f"Success rate: {(passed / total * 100):.1f}%")
    print("=" * 50)

    REPORT_DIR.mkdir(exist_ok=True)
    report = {
        "timestamp": datetime.now().isoformat(),
        "passed": passed,
        "failed": total - passed,
        "results": results,
    }
    report_path = REPORT_DIR / f"report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
    report_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    # keep only the latest 20 reports - an unbounded folder would repeat
    # the same disk-fill problem as unbounded backups/exports.
    for old in sorted(REPORT_DIR.glob("report_*.json"))[:-20]:
        old.unlink()
    print(f"\n[OK] Report saved to {report_path}")


if __name__ == "__main__":
    main()
