import unittest
from types import SimpleNamespace

from enclave_sdk import pytest_plugin
from enclave_sdk.pytest_plugin import MARKER, capability_supported, pytest_addoption


class FakeGroup:
    def __init__(self):
        self.options = []

    def addoption(self, *args, **kwargs):
        self.options.append((args, kwargs))


class FakeParser:
    def __init__(self):
        self.group = FakeGroup()

    def getgroup(self, name):
        assert name == "enclave"
        return self.group


class FakeDaemon:
    def __init__(self, capabilities):
        self.enclave = SimpleNamespace(info=lambda: {"capabilities": capabilities})


class FakeItem:
    def __init__(self, marker_args=None, daemon=None):
        self._marker = (
            None if marker_args is None else SimpleNamespace(args=marker_args)
        )
        self.requested = []
        self._daemon = daemon
        self._request = SimpleNamespace(
            getfixturevalue=self._getfixturevalue,
        )

    def get_closest_marker(self, name):
        assert name == MARKER
        return self._marker

    def _getfixturevalue(self, name):
        self.requested.append(name)
        return self._daemon


class CapabilitySupportedTest(unittest.TestCase):
    def test_supported(self):
        self.assertTrue(
            capability_supported({"capabilities": {"network_policy": True}}, "network_policy")
        )

    def test_string_values_count_as_supported(self):
        self.assertTrue(
            capability_supported(
                {"capabilities": {"iptables_backend": "nf_tables"}}, "iptables_backend"
            )
        )

    def test_unsupported(self):
        for info in (
            {"capabilities": {"network_policy": False}},
            {"capabilities": {}},
            {"capabilities": None},
            {},
            None,
        ):
            with self.subTest(info=info):
                self.assertFalse(capability_supported(info, "network_policy"))


class OptionParsingTest(unittest.TestCase):
    def test_options_and_defaults(self):
        parser = FakeParser()
        pytest_addoption(parser)
        defaults = {
            args[0]: kwargs.get("default") for args, kwargs in parser.group.options
        }
        self.assertEqual(
            defaults,
            {
                "--enclave-binary": None,
                "--enclave-no-sudo": False,
                "--enclave-prefix": "enclave-pytest-",
                "--enclave-sandbox": "pytest",
                "--enclave-keep-on-failure": False,
            },
        )


class MarkerSetupTest(unittest.TestCase):
    def setUp(self):
        self._real_pytest = pytest_plugin.pytest

    def tearDown(self):
        pytest_plugin.pytest = self._real_pytest

    def _stub_pytest(self):
        skipped = []

        def skip(reason):
            skipped.append(reason)
            raise Skipped(reason)

        pytest_plugin.pytest = SimpleNamespace(skip=skip)
        return skipped

    def test_no_marker_leaves_fixtures_alone(self):
        self._stub_pytest()
        item = FakeItem()
        self.assertIsNone(pytest_plugin.pytest_runtest_setup(item))
        self.assertEqual(item.requested, [])

    def test_supported_capability_runs(self):
        self._stub_pytest()
        item = FakeItem(("network_policy",), FakeDaemon({"network_policy": True}))
        self.assertIsNone(pytest_plugin.pytest_runtest_setup(item))
        self.assertEqual(item.requested, ["enclave_daemon"])

    def test_missing_capability_skips(self):
        skipped = self._stub_pytest()
        item = FakeItem(("network_policy",), FakeDaemon({"network_policy": False}))
        with self.assertRaises(Skipped):
            pytest_plugin.pytest_runtest_setup(item)
        self.assertEqual(skipped, ["enclave daemon lacks capability: network_policy"])

    def test_marker_name(self):
        self.assertEqual(MARKER, "requires_capability")


class Skipped(Exception):
    pass


if __name__ == "__main__":
    unittest.main()
