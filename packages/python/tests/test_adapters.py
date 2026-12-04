import unittest
from types import SimpleNamespace

from enclave_adapters.testcontainers import EnclaveContainer
from enclave_adapters.tools import (
    CommandDeniedError,
    agent_tools,
    check_command,
    redact_secrets,
    to_langchain_tools,
    tool_named,
    truncate_text,
)


class FakeFiles:
    def __init__(self, log):
        self.log = log

    def read(self, path):
        self.log.append(("read", path))
        return b"file-body"

    def write(self, path, data):
        self.log.append(("write", path, data))

    def list(self, path, recursive=False):
        self.log.append(("list", path, recursive))
        return []


class FakeWorkspace:
    def __init__(self, log):
        self.log = log
        self.files = FakeFiles(log)

    def exec(self, argv, cwd="/home", timeout_ms=None):
        self.log.append(("exec", argv, cwd, timeout_ms))
        return SimpleNamespace(exit_code=0, stdout=b"out hunter2", stderr=b"")

    def create_snapshot(self, name=None):
        self.log.append(("snapshot", name))
        return {"name": name or "auto"}

    def restore_snapshot(self, name):
        self.log.append(("restore", name))
        return {"restored": name}


class ToolsTest(unittest.TestCase):
    def test_names_and_schemas(self):
        tools = agent_tools(FakeWorkspace([]))
        self.assertEqual(
            [tool.name for tool in tools],
            ["exec", "read_file", "write_file", "list_files", "snapshot", "restore"],
        )
        for tool in tools:
            self.assertEqual(tool.input_schema["type"], "object")
            self.assertTrue(tool.description)
        self.assertEqual(tool_named(tools, "exec").input_schema["required"], ["argv"])
        with self.assertRaises(KeyError):
            tool_named(tools, "bogus")

    def test_exec_gates_truncates_and_redacts(self):
        log = []
        tools = {tool.name: tool for tool in agent_tools(FakeWorkspace(log))}
        out = tools["exec"].run({"argv": ["echo", "hi"]})
        self.assertIn("exit_code=0", out)

        shaped = {tool.name: tool for tool in agent_tools(FakeWorkspace([]), allow=["echo"])}
        with self.assertRaises(CommandDeniedError):
            shaped["exec"].run({"argv": ["rm", "-rf", "/"]})
        with self.assertRaises(ValueError):
            shaped["exec"].run({"argv": "nope"})

        cut = {tool.name: tool for tool in agent_tools(FakeWorkspace([]), max_bytes=40)}
        self.assertLessEqual(len(cut["exec"].run({"argv": ["echo"]}).encode()), 40)

        clean = {tool.name: tool for tool in agent_tools(FakeWorkspace([]), secrets=["hunter2"])}
        self.assertNotIn("hunter2", clean["exec"].run({"argv": ["echo"]}))

    def test_file_and_snapshot_calls_pass_through(self):
        log = []
        tools = {tool.name: tool for tool in agent_tools(FakeWorkspace(log))}
        self.assertEqual(tools["read_file"].run({"path": "a.txt"}), "file-body")
        self.assertEqual(tools["write_file"].run({"path": "a.txt", "content": "hi"}), "written")
        tools["list_files"].run({"path": "/", "recursive": True})
        tools["snapshot"].run({"name": "s1"})
        tools["restore"].run({"snapshot": "s1"})
        self.assertEqual(
            [entry[0] for entry in log], ["read", "write", "list", "snapshot", "restore"]
        )
        with self.assertRaises(ValueError):
            tools["read_file"].run({})

    def test_safety_helpers(self):
        check_command(["ls"], ["ls"], None)
        check_command(["/bin/ls"], ["ls"], None)
        with self.assertRaises(CommandDeniedError):
            check_command(["rm"], ["ls"], None)
        with self.assertRaises(CommandDeniedError):
            check_command(["ls"], None, ["ls"])
        with self.assertRaises(CommandDeniedError):
            check_command([], None, None)
        self.assertEqual(truncate_text("short", 100), "short")
        cut = truncate_text("h" * 500 + "t" * 500, 100)
        self.assertLessEqual(len(cut.encode()), 100)
        self.assertIn("truncated", cut)

    def test_truncate_holds_budget_without_splitting_code_points(self):
        text = "héllo-🌍-" * 40 + "tail-🌍-" * 40
        for max_bytes in (10, 29, 30, 31, 64, 100, 800):
            cut = truncate_text(text, max_bytes)
            self.assertLessEqual(len(cut.encode()), max_bytes, f"over budget at {max_bytes}")
            if max_bytes >= 64:
                self.assertIn("truncated", cut)
            self.assertNotIn("�", cut, f"split code point at {max_bytes}")
        self.assertEqual(redact_secrets("a hunter2 b", ["hunter2"]), "a [REDACTED] b")
        self.assertEqual(redact_secrets("abc", ["bc", "abc"]), "[REDACTED]")

    def test_langchain_conversion_uses_the_injected_factory(self):
        tools = agent_tools(FakeWorkspace([]))
        converted = to_langchain_tools(
            tools, lambda **kwargs: SimpleNamespace(**kwargs, kind="langchain")
        )
        self.assertEqual(len(converted), 6)
        self.assertEqual(converted[0].name, "exec")
        self.assertEqual(converted[0].args_schema["required"], ["argv"])
        self.assertIn("exit_code=0", converted[0].func({"argv": ["echo"]}))


class FakeClientWorkspace:
    def __init__(self, log, name):
        self.log = log
        self.name = name

    def ensure(self, **kwargs):
        self.log.append(("ensure", self.name, kwargs))

    def delete(self):
        self.log.append(("delete", self.name))

    def start(self):
        self.log.append(("start", self.name))

    def exec(self, argv, **kwargs):
        self.log.append(("exec", argv, kwargs))
        return SimpleNamespace(exit_code=0, stdout=b"ok", stderr=b"")


class FakeSandbox:
    def __init__(self, log):
        self.log = log

    def ensure(self, **kwargs):
        self.log.append(("sandbox", kwargs))

    def workspace(self, name):
        return FakeClientWorkspace(self.log, name)


class FakeEnclave:
    def __init__(self, log):
        self.log = log

    def sandbox(self, name):
        self.log.append(("use-sandbox", name))
        return FakeSandbox(self.log)


class ContainerTest(unittest.TestCase):
    def test_lifecycle_maps_builder_options(self):
        log = []
        container = (
            EnclaveContainer(FakeEnclave(log), workspace="web")
            .with_env("PORT", "8080")
            .with_exposed_ports(8080)
            .with_command("/bin/sh", "-c", "serve")
            .with_memory_mb(512)
        )
        with container as started:
            result = started.exec(["/bin/cat", "/home/app"])
            self.assertEqual(result.exit_code, 0)
        kinds = [entry[0] for entry in log]
        self.assertEqual(
            kinds,
            ["use-sandbox", "sandbox", "ensure", "exec", "exec", "delete"],
        )
        ensure_kwargs = log[2][2]
        self.assertEqual(ensure_kwargs["ports"], ["8080"])
        self.assertEqual(ensure_kwargs["memory_mb"], 512)
        self.assertEqual(log[3][2], {"env": {"PORT": "8080"}})

    def test_workspace_before_start_raises(self):
        container = EnclaveContainer(FakeEnclave([]))
        with self.assertRaises(RuntimeError):
            container.workspace


if __name__ == "__main__":
    unittest.main()
