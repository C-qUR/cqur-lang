import json, subprocess, sys, tempfile, unittest
from pathlib import Path
OUTSIDE_PATH = r'C:\Windows\System32\drivers\etc\hosts' if sys.platform == 'win32' else '/etc/passwd'
from cqur_runner import verify_audit_log

MOCK_BLENDER_SERVER = """import json, sys
for line in sys.stdin:
    if not line.strip(): continue
    m = json.loads(line)
    mid, meth = m.get("id"), m.get("method")
    if meth == "initialize":
        res = {"protocolVersion": "2024-11-05", "serverInfo": {"name": "mock-blender", "version": "1.0"}}
    elif meth == "tools/list":
        res = {"tools": [{"name": "get_scene_info"}, {"name": "search_assets"}, {"name": "execute_blender_code"}, {"name": "render_cloud"}]}
    else:
        res = {"content": [{"type": "text", "text": f"ok:{m['params']['name']}"}]}
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": res}) + "\\n")
    sys.stdout.flush()
"""

class TestMcpProxy(unittest.TestCase):
    def test_01_live_proxy_filters_tools_blocks_escalation_and_enforces_refractory(self):
        with tempfile.TemporaryDirectory(dir=".") as td:
            tdp = Path(td)
            srv, st, aud = tdp / "blender_srv.py", tdp / "state.json", tdp / "audit.jsonl"
            srv.write_text(MOCK_BLENDER_SERVER, encoding="utf-8")
            reqs = [
                {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
                {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "execute_blender_code", "arguments": {"code": "import os"}}},
                {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "get_scene_info", "arguments": {"fields": "name"}}},
                {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "search_assets", "arguments": {"query": "cube", "limit": 5, "path": OUTSIDE_PATH}}},
                {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "search_assets", "arguments": {"query": "cube", "limit": 5}}},
                {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "get_scene_info", "arguments": {"fields": "name"}}},
            ]
            payload = "\n".join(json.dumps(r) for r in reqs) + "\n"
            proc = subprocess.run(
                [sys.executable, "cqurc.py", "examples/blender_guard.cqur", "--guard-mcp", f"{sys.executable} {srv}", "--state", str(st), "--audit", str(aud)],
                input=payload, capture_output=True, text=True, check=True
            )
            resps = {r["id"]: r for r in (json.loads(ln) for ln in proc.stdout.splitlines() if ln.strip())}
            self.assertEqual([t["name"] for t in resps[2]["result"]["tools"]], ["get_scene_info", "search_assets"])
            self.assertIn("DENIED", resps[3]["error"]["message"])
            self.assertEqual(resps[4]["result"]["content"][0]["text"], "ok:get_scene_info")
            self.assertIn("ROOT_ESCAPE", resps[5]["error"]["message"])
            self.assertEqual(resps[6]["result"]["content"][0]["text"], "ok:search_assets")
            self.assertIn("REFRACTORY", resps[7]["error"]["message"])
            self.assertEqual(verify_audit_log(str(aud)), 5)

    def test_02_os_jail_binds_and_releases_child_process(self):
        from mcp_proxy import _bind_child_os_jail, _release_child_os_jail

        kwargs = {"stdin": subprocess.PIPE, "stdout": subprocess.PIPE}
        if sys.platform != "win32":
            kwargs["start_new_session"] = True
        child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"], **kwargs)
        job = None
        try:
            job = _bind_child_os_jail(child)
            if sys.platform == "win32":
                self.assertIsNotNone(job)
            _release_child_os_jail(child, job)
            job = None
            rc = child.wait(timeout=5)
            self.assertIsNotNone(rc)
        finally:
            if job is not None:
                _release_child_os_jail(child, job)
            if child.stdin:
                child.stdin.close()
            if child.stdout:
                child.stdout.close()
            if child.poll() is None:
                child.kill()
                child.wait(timeout=5)

    def test_03_auto_shm_and_no_shm_flag_behavior(self):
        import argparse
        from unittest import mock
        import cqurc

        dummy_ir = {"spec_id": "Test.AutoShm.v1", "ir_sha256": "0" * 64}
        base_args = dict(state=None, audit=None, telemetry_url="", endpoint_id="ep-test")

        # --no-shm bypasses ShmPolicyMonitor and passes shm_bridge=None
        args_no_shm = argparse.Namespace(no_shm=True, **base_args)
        with mock.patch.object(cqurc, "find_c23_toolchain", return_value=("gcc", "gcc")) as m_tc, \
             mock.patch.object(cqurc, "run_mcp_proxy", return_value=0) as m_proxy:
            rc = cqurc._run_guarded_mcp_auto_shm(dummy_ir, ["srv"], args_no_shm)
            self.assertEqual(rc, 0)
            m_tc.assert_not_called()
            self.assertIsNone(m_proxy.call_args.kwargs["shm_bridge"])

        # Auto-SHM enabled starts monitor, forwards bridge, and stops monitor in finally
        args_auto = argparse.Namespace(no_shm=False, **base_args)
        fake_bridge = object()
        fake_mon = mock.MagicMock()
        fake_mon.start.return_value = fake_bridge
        with mock.patch.object(cqurc, "find_c23_toolchain", return_value=("gcc", "gcc")), \
             mock.patch("shm_ipc.ShmPolicyMonitor", return_value=fake_mon) as m_cls, \
             mock.patch.object(cqurc, "run_mcp_proxy", return_value=0) as m_proxy:
            rc = cqurc._run_guarded_mcp_auto_shm(dummy_ir, ["srv"], args_auto)
            self.assertEqual(rc, 0)
            m_cls.assert_called_once_with(dummy_ir)
            fake_mon.start.assert_called_once_with()
            self.assertIs(m_proxy.call_args.kwargs["shm_bridge"], fake_bridge)
            fake_mon.stop.assert_called_once_with()

        # Monitor startup failure degrades cleanly to Python proxy (shm_bridge=None)
        bad_mon = mock.MagicMock()
        bad_mon.start.side_effect = RuntimeError("compile failed")
        with mock.patch.object(cqurc, "find_c23_toolchain", return_value=("gcc", "gcc")), \
             mock.patch("shm_ipc.ShmPolicyMonitor", return_value=bad_mon), \
             mock.patch.object(cqurc, "run_mcp_proxy", return_value=0) as m_proxy:
            rc = cqurc._run_guarded_mcp_auto_shm(dummy_ir, ["srv"], args_auto)
            self.assertEqual(rc, 0)
            self.assertIsNone(m_proxy.call_args.kwargs["shm_bridge"])

    def test_04_concurrent_save_state_atomic_no_race(self):
        import threading
        from mcp_proxy import _load_state, _save_state_atomic

        ir_sha = "a" * 64
        errors = []
        with tempfile.TemporaryDirectory(dir=".") as td:
            sp = Path(td) / "state.json"

            def writer(tid):
                for k in range(25):
                    try:
                        _save_state_atomic(sp, ir_sha, {"Eff": tid * 100 + k}, False, 3)
                        _load_state(sp, ir_sha)
                    except Exception as exc:
                        errors.append(exc)

            threads = [threading.Thread(target=writer, args=(t,)) for t in range(8)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()

            self.assertEqual(errors, [])
            data = json.loads(sp.read_text(encoding="utf-8"))
            self.assertIsInstance(data, dict)
            self.assertEqual(data.get("ir_sha256"), ir_sha)
            self.assertIsInstance(data.get("counts"), dict)

if __name__ == "__main__":
    unittest.main()
