import os
import shutil
import subprocess
import tarfile
import tempfile
import unittest

from enclave_sdk.runtime import (
    RuntimeError,
    archive_name,
    current_version,
    doctor,
    install,
    installed_versions,
    parse_public_key,
    remove,
    resolve_paths,
    use,
    verification_key,
    verify,
    verify_file,
)

FIXTURES = os.path.join(os.path.dirname(__file__), "fixtures")


class MinisignTest(unittest.TestCase):
    def test_tool_signed_fixture_verifies_and_tampering_fails(self):
        with open(os.path.join(FIXTURES, "test.pub"), encoding="utf-8") as handle:
            key = parse_public_key(handle.read())
        payload = os.path.join(FIXTURES, "payload.bin")
        signature = os.path.join(FIXTURES, "payload.bin.minisig")
        verify_file(payload, signature, key)
        with open(os.path.join(FIXTURES, "other.pub"), encoding="utf-8") as handle:
            other = parse_public_key(handle.read())
        with self.assertRaises(Exception):
            verify_file(payload, signature, other)
        directory = tempfile.mkdtemp(prefix="enclave-runtime-sig-")
        try:
            tampered = os.path.join(directory, "payload.bin")
            with open(tampered, "wb") as handle:
                handle.write(b"tampered payload")
            with self.assertRaises(Exception):
                verify_file(tampered, signature, key)
        finally:
            shutil.rmtree(directory, ignore_errors=True)


class LayoutTest(unittest.TestCase):
    def test_archive_names_follow_the_host(self):
        self.assertEqual(archive_name("x86_64"), "enclave-linux-x86_64.tar.gz")
        self.assertEqual(archive_name("aarch64"), "enclave-linux-aarch64.tar.gz")
        with self.assertRaises(RuntimeError):
            archive_name("ppc64")

    def _archive(self, directory):
        binary = os.path.join(directory, "enclave")
        with open(binary, "w", encoding="utf-8") as handle:
            handle.write("#!/bin/sh\necho test-runtime\n")
        archive = os.path.join(directory, "enclave-test.tar.gz")
        with tarfile.open(archive, "w:gz") as tar:
            tar.add(binary, arcname="enclave")
        return archive

    def test_install_from_local_archive_manages_versions(self):
        prefix = tempfile.mkdtemp(prefix="enclave-runtime-prefix-")
        work = tempfile.mkdtemp(prefix="enclave-runtime-tar-")
        try:
            paths = resolve_paths(prefix)
            archive = self._archive(work)
            manifest = install(version="1.2.3", from_path=archive, prefix=prefix)
            self.assertEqual(manifest["version"], "1.2.3")
            self.assertEqual(installed_versions(paths), ["1.2.3"])
            self.assertEqual(current_version(paths), "1.2.3")
            self.assertTrue(verify(paths)["ok"])
            with self.assertRaises(RuntimeError):
                install(version="1.2.3", from_path=archive, prefix=prefix)
            install(version="1.2.3", from_path=archive, prefix=prefix, force=True)
            install(version="2.0.0", from_path=archive, prefix=prefix)
            use(paths, "2.0.0")
            self.assertEqual(current_version(paths), "2.0.0")
            with self.assertRaises(RuntimeError):
                remove(paths, "2.0.0")
            remove(paths, "1.2.3")
            self.assertEqual(installed_versions(paths), ["2.0.0"])
            remove(paths, "2.0.0", force=True)
            self.assertIsNone(current_version(paths))
        finally:
            shutil.rmtree(prefix, ignore_errors=True)
            shutil.rmtree(work, ignore_errors=True)

    def test_install_rejects_a_bogus_sibling_signature(self):
        prefix = tempfile.mkdtemp(prefix="enclave-runtime-badsig-")
        work = tempfile.mkdtemp(prefix="enclave-runtime-tar-")
        try:
            archive = self._archive(work)
            with open(f"{archive}.minisig", "w", encoding="utf-8") as handle:
                handle.write("not a signature\n")
            with self.assertRaises(Exception):
                install(version="9.9.9", from_path=archive, prefix=prefix)
        finally:
            shutil.rmtree(prefix, ignore_errors=True)
            shutil.rmtree(work, ignore_errors=True)

    def test_doctor_reports_an_install_plan(self):
        prefix = tempfile.mkdtemp(prefix="enclave-runtime-doctor-")
        try:
            plan = doctor(prefix)
            self.assertIsNone(plan["binary"])
            self.assertEqual(plan["versions"], [])
            self.assertTrue(plan["actions"])
        finally:
            shutil.rmtree(prefix, ignore_errors=True)

    def test_module_entry_point_lists_versions(self):
        prefix = tempfile.mkdtemp(prefix="enclave-runtime-cli-")
        work = tempfile.mkdtemp(prefix="enclave-runtime-tar-")
        try:
            archive = self._archive(work)
            install(version="3.0.0", from_path=archive, prefix=prefix)
            env = dict(os.environ)
            env["PYTHONPATH"] = os.pathsep.join(
                [os.path.join(os.path.dirname(__file__), "..")]
                + ([env["PYTHONPATH"]] if env.get("PYTHONPATH") else [])
            )
            completed = subprocess.run(
                ["python3", "-m", "enclave.runtime", "list", "--prefix", prefix],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            self.assertIn("3.0.0", completed.stdout)
        finally:
            shutil.rmtree(prefix, ignore_errors=True)
            shutil.rmtree(work, ignore_errors=True)


class VerificationKeyTest(unittest.TestCase):
    def test_prefers_the_operator_trust_file(self):
        prefix = tempfile.mkdtemp(prefix="enclave-runtime-key-")
        try:
            paths = resolve_paths(prefix)
            fallback = verification_key(paths)
            self.assertEqual(len(fallback), 2)
            os.makedirs(os.path.dirname(paths.trust_key), exist_ok=True)
            shutil.copy(
                os.path.join(FIXTURES, "test.pub"), paths.trust_key
            )
            pinned = verification_key(paths)
            verify_file(
                os.path.join(FIXTURES, "payload.bin"),
                os.path.join(FIXTURES, "payload.bin.minisig"),
                pinned,
            )
        finally:
            shutil.rmtree(prefix, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
