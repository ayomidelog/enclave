import unittest
from support import SdkTestBase
from support import Handler
from enclave_sdk import Enclave


class ExecTest(SdkTestBase):

    def test_exec_decodes_output_and_sends_env(self):
        enc = Enclave.connect(self.socket_path)
        result = enc.sandbox("demo").workspace("app").exec(
            ["/bin/sh", "-lc", "python3 --version"], env={"NODE_ENV": "test"}
        )
        self.assertEqual(result.exit_code, 0)
        self.assertEqual(result.stdout, b"v3.12\n")
        exec_record = next(
            record
            for record in Handler.records
            if str(record["path"]).endswith("/workspaces/app/exec")
        )
        self.assertIn(b"NODE_ENV", exec_record["body"])

    def test_exec_streams_output_and_stdin(self):
        enc = Enclave.connect(self.socket_path)
        stream = enc.sandbox("demo").workspace("app").exec_stream(
            ["cat"], pty=True, rows=30, cols=90
        )
        self.assertEqual(stream.job_id, "job-1")
        stream.resize(100, 40)
        stream.write_stdin("hello\n")
        output = list(stream)
        result = stream.wait()
        self.assertEqual([chunk.data for chunk in output], [b"first\n", b"got:hello\n"])
        self.assertEqual(result.exit_code, 0)
        self.assertEqual(stream.meta["workspace_id"], "app-1")
        self.assertEqual(Handler.controls, [{"resize": {"cols": 100, "rows": 40}}])

    def test_processes_and_jobs(self):
        enc = Enclave.connect(self.socket_path)
        ws = enc.sandbox("demo").workspace("app")
        self.assertEqual(ws.processes(tree=True)[0]["state"], "S")
        self.assertEqual(ws.process(42)["pid"], 42)
        ws.signal(42, "TERM")
        ws.kill(42)
        self.assertEqual(ws.kill_all(100)["remaining"], 0)
        self.assertEqual(ws.jobs()[0]["id"], "job-1")
        ws.cancel_job("job-1")

if __name__ == "__main__":
    unittest.main()
