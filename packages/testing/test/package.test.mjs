import assert from "node:assert/strict";
import test from "node:test";

import { Enclave, startEnclave, withEnclave } from "../dist/index.js";

test("exports the fixture surface", () => {
  assert.equal(typeof startEnclave, "function");
  assert.equal(typeof withEnclave, "function");
  assert.equal(typeof Enclave.connect, "function");
});
