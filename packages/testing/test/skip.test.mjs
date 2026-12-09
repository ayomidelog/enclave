import assert from "node:assert/strict";
import test from "node:test";

import { skipIfUnsupported } from "../dist/index.js";

const clientWith = (capabilities) => ({
  info: async () => ({ capabilities }),
});

test("resolves when the daemon reports the capability", async () => {
  await skipIfUnsupported(clientWith({ network_policy: true }), "network_policy");
  await skipIfUnsupported(clientWith({ iptables_backend: "nf_tables" }), "iptables_backend");
});

test("throws a skip-coded error when the capability is absent", async () => {
  for (const capabilities of [{ network_policy: false }, {}, undefined]) {
    await assert.rejects(() => skipIfUnsupported(clientWith(capabilities), "network_policy"), (error) => {
      assert.equal(error.code, "ENCLAVE_TEST_SKIP");
      assert.match(error.message, /network_policy/);
      return true;
    });
  }
});
