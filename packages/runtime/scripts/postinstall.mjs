// Opt-in install step: set ENCLAVE_AUTO_INSTALL=1 to fetch a runtime while
// installing this package. It never fails the install; a failure prints why
// and leaves the runtime to be installed explicitly.
try {
  if (process.env["ENCLAVE_AUTO_INSTALL"] !== "1") process.exit(0);
  const { install } = await import("../dist/index.js");
  const version = process.env["ENCLAVE_VERSION"];
  const manifest = await install(version === undefined ? {} : { version });
  console.log(`enclave-runtime: installed ${manifest.version}`);
} catch (error) {
  console.warn(
    `enclave-runtime: automatic install skipped: ${error instanceof Error ? error.message : String(error)}`,
  );
}
