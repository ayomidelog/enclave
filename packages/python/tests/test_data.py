import unittest
from support import SdkTestBase
from support import Handler
from enclave_sdk import Enclave


class DataTest(SdkTestBase):

    def test_files_write_read_and_list(self):
        enc = Enclave.connect(self.socket_path)
        files = enc.sandbox("demo").workspace("app").files
        files.write("/home/notes.md", b"hello")
        self.assertEqual(files.read("/home/notes.md"), b"file-body")
        self.assertEqual(files.list("/home")[0].name, "notes.md")

    def test_framed_file_stream(self):
        enc = Enclave.connect(self.socket_path)
        stream = enc.sandbox("demo").workspace("app").stream_file("/home/x")
        body = b""
        exited = False
        for message in stream:
            if message.type == "stdout":
                body += message.data
            if message.type == "exit":
                exited = True
        self.assertEqual(body, b"file-body")
        self.assertTrue(exited)

    def test_snapshot_archive_download_and_upload(self):
        enc = Enclave.connect(self.socket_path)
        ws = enc.sandbox("demo").workspace("app")
        stream = ws.download_archive("snap-1", offset=16)
        body = b""
        meta = None
        for message in stream:
            if message.type == "meta":
                meta = message.value
            if message.type == "stdout":
                body += message.data
        self.assertEqual(meta["snapshot"], "snap-1")
        self.assertEqual(body, b"archive-bytes")
        call = next(
            record
            for record in Handler.records
            if "/archive?" in str(record["path"])
        )
        self.assertEqual(call["method"], "GET")
        self.assertTrue(call["path"].endswith("/snapshots/snap-1/archive?offset=16"))
        result = ws.upload_chunk(
            "session-1", 0, True, b"chunk-bytes", name="snap-2", replace=True
        )
        self.assertEqual(result["received"], len(b"chunk-bytes"))
        call = Handler.records[-1]
        self.assertEqual(call["method"], "POST")
        self.assertIn("/snapshots/import-stream?", call["path"])
        self.assertIn("session=session-1", call["path"])
        self.assertIn("offset=0", call["path"])
        self.assertIn("final=true", call["path"])
        self.assertIn("name=snap-2", call["path"])
        self.assertIn("replace=true", call["path"])
        self.assertEqual(call["body"], b"chunk-bytes")

    def test_snapshots(self):
        enc = Enclave.connect(self.socket_path)
        ws = enc.sandbox("demo").workspace("app")
        self.assertEqual(ws.snapshots()[0]["name"], "snap-1")
        self.assertEqual(ws.create_snapshot("snap-1")["name"], "snap-1")
        self.assertEqual(ws.restore_snapshot("snap-1")["restored"], "snap-1")
        self.assertEqual(ws.verify_snapshot("snap-1")["valid"], True)
        self.assertEqual(ws.diff_snapshots("snap-0", "snap-1")["changed"], [])
        self.assertEqual(ws.delete_snapshot("snap-1")["deleted"], "snap-1")

if __name__ == "__main__":
    unittest.main()
