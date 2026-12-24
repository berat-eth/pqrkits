import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { join } from "node:path";

const root = import.meta.dirname;
const windows = process.platform === "win32";
const python = join(root, ".venv", windows ? "Scripts/python.exe" : "bin/python");

function run(title, command, args, cwd = ".") {
  console.log(`\n=== ${title}`);
  const shell = windows && command === "npm";
  const { status, error } = spawnSync(command, args, { cwd: join(root, cwd), stdio: "inherit", shell });
  if (status !== 0) {
    console.error(`\nFAILED: ${title}${error ? ` (${error.message})` : ""}`);
    process.exit(1);
  }
}

run("Rust: format", "cargo", ["fmt", "--all", "--check"]);
run("Rust: lint", "cargo", ["clippy", "--workspace", "--all-targets", "--", "-D", "warnings"]);
run("Rust: core", "cargo", ["test", "-p", "pqrkit"]);
run("Command line: build", "cargo", ["build", "--release", "-p", "pqrkit-cli"]);

run("Node: install", "npm", ["ci"], "node");
run("Node: build", "npm", ["run", "build"], "node");
run("Node: test", "npm", ["test"], "node");

if (!existsSync(python)) run("Python: environment", windows ? "python" : "python3", ["-m", "venv", ".venv"]);
run("Python: install", python, ["-m", "pip", "install", "-q", "maturin>=1.9,<2", "cryptography>=44"]);
run("Python: build", python, ["-m", "maturin", "develop", "--release"], "python");
run("Python: test", python, ["-m", "unittest", "discover", "tests"], "python");

run("Independent mathematics", python, ["-m", "unittest", "-v", "test_math"], "tests");
run("Interoperability", python, ["-m", "unittest", "-v", "test_interop"], "tests");
console.log("\nALL TESTS PASSED");
