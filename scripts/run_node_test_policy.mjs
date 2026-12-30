import fs from "node:fs";
import path from "node:path";
import process from "node:process";
import { spawnSync } from "node:child_process";

const SAFE_PATH = /^[A-Za-z0-9_.-]+(?:\/[A-Za-z0-9_.-]+)*\.(?:cjs|js|mjs)$/;
const expectedKeys = ["adapter", "test_files", "unexpected_skip_policy", "version"];

function fail(message) {
  process.stderr.write(`${message}\n`);
  process.exit(2);
}

function parseCount(output, name) {
  const matches = [...output.matchAll(new RegExp(`^# ${name} (\\d+)$`, "gm"))];
  if (matches.length !== 1) {
    fail(`node TAP output has no unique ${name} count`);
  }
  return Number(matches[0][1]);
}

function counts(output) {
  const value = {
    tests: parseCount(output, "tests"),
    passed: parseCount(output, "pass"),
    failed: parseCount(output, "fail"),
    skipped: parseCount(output, "skipped"),
    todo: parseCount(output, "todo"),
  };
  if (
    value.tests <= 0 ||
    value.passed !== value.tests ||
    value.failed !== 0 ||
    value.skipped !== 0 ||
    value.todo !== 0
  ) {
    fail(`node test file was not fully green: ${JSON.stringify(value)}`);
  }
  return value;
}

if (process.argv.length !== 6 || process.argv[2] !== "--policy" || process.argv[4] !== "--output") {
  fail("usage: run_node_test_policy.mjs --policy PATH --output DIR");
}
const policyPath = path.resolve(process.argv[3]);
const output = path.resolve(process.argv[5] ?? "");
if (!output) {
  fail("node evidence output path is missing");
}
const policy = JSON.parse(fs.readFileSync(policyPath, "utf8"));
const vitest = policy.version === 2;
if (vitest) expectedKeys.push("vitest_files");
const safeVitest = /^[A-Za-z0-9_.-]+(?:\/[A-Za-z0-9_.-]+)*\.(?:test|spec)\.[cm]?[jt]sx?$/;
const suite = policy.vitest_files ?? {};
const files = Object.keys(suite);
if (
  Object.keys(policy).sort().join("\0") !== expectedKeys.sort().join("\0") ||
  (!vitest && policy.version !== 1) ||
  policy.adapter !== (vitest ? "vitest" : "node-test") ||
  policy.unexpected_skip_policy !== "fail" ||
  !Array.isArray(policy.test_files) ||
  (vitest && (!files.length || Array.isArray(suite))) ||
  files.some((p) => !safeVitest.test(p) || !Number.isInteger(suite[p]) || suite[p] < 1 || suite[p] > 100000) ||
  policy.test_files.some((item, i) => typeof item !== "string" || !SAFE_PATH.test(item) ||
    (i > 0 && item <= policy.test_files[i - 1]))
) {
  fail("protected Node test policy is invalid");
}

const allFiles = [...files, ...policy.test_files];
if (allFiles.length === 0 || allFiles.length > 128 ||
    (vitest && new Set(allFiles.map((p) => p.toLowerCase())).size !== allFiles.length)) {
  fail("invalid protected file inventory");
}
const root = "/workspace/target";
for (const relative of allFiles) {
  const name = path.resolve(root, relative);
  if ((vitest && relative.length > 512) || relative.split("/").includes("node_modules") ||
      name !== root + "/" + relative || !fs.existsSync(name) ||
      fs.realpathSync(name) !== name || !fs.statSync(name).isFile()) {
    fail("declared Node test file is unavailable");
  }
}

// The private output mount assigns the runner's group to each new file.
// Set the final mode on the open descriptor even with a restrictive umask.
function writeEvidence(name, data) {
  const fd = fs.openSync(path.join(output, name), "wx", 0o600);
  try {
    fs.writeFileSync(fd, data);
    fs.fchmodSync(fd, 0o640);
  } finally {
    fs.closeSync(fd);
  }
}

fs.mkdirSync(output, { recursive: true });
if (vitest) {
  const base = root + "/node_modules/vitest";
  const entry = base + "/vitest.mjs";
  const pnpmVitestPrefix = root + "/node_modules/.pnpm/vitest@4.1.12";
  const pnpmPeerSuffix = /^(?:_[A-Za-z0-9._@+-]{1,200})?\/node_modules\/vitest$/;
  let realBase;
  let realEntry;
  let realPkg;
  let metadata;
  try {
    realBase = fs.realpathSync(base);
    const pnpmAllowed =
      realBase.startsWith(pnpmVitestPrefix) &&
      !realBase.slice(pnpmVitestPrefix.length).includes("..") &&
      pnpmPeerSuffix.test(realBase.slice(pnpmVitestPrefix.length));
    realEntry = fs.realpathSync(entry);
    realPkg = fs.realpathSync(base + "/package.json");
    if (
      (realBase !== base && !pnpmAllowed) ||
      realEntry !== realBase + "/vitest.mjs" ||
      realPkg !== realBase + "/package.json" ||
      !fs.lstatSync(realEntry).isFile() ||
      !fs.lstatSync(realPkg).isFile()
    ) {
      fail("unexpected Vitest installation");
    }
    metadata = JSON.parse(fs.readFileSync(realPkg, "utf8"));
  } catch {
    fail("unexpected Vitest installation");
  }
  if (metadata.name !== "vitest" || metadata.version !== "4.1.12") {
    fail("unexpected Vitest installation");
  }
  // Run discovery once. The independent Python verifier compares the exact result set
  // with the protected manifest, including unexpected files and minimum assertion counts.
  // Keep the original directory open across the child process. Read only the
  // regular file opened relative to that directory, without following a link.
  const { O_RDONLY, O_NOFOLLOW, O_DIRECTORY, O_NONBLOCK } = fs.constants;
  const folder = fs.mkdtempSync("/tmp/vitest-");
  const dir = fs.openSync(folder, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
  const report = path.join(folder, "report.json");
  const result = spawnSync(process.execPath, [
    realEntry, "run", "--reporter=json", "--configLoader=bundle", "--maxWorkers=2",
    `--outputFile=${report}`, "--dangerouslyIgnoreUnhandledErrors=false",
    ...policy.test_files.map((file) => `--exclude=${file}`),
    "--no-cache", "--no-watch", "--passWithNoTests=false", "--allowOnly=false",
  ], {
    cwd: root,
    env: { CI: "true", HOME: "/tmp", PATH: process.env.PATH },
    maxBuffer: 10_000_000,
    timeout: 1_800_000,
  });
  if (result.error || result.status !== 0) {
    fail("Vitest did not return a successful report");
  }
  const fd = fs.openSync(`/proc/self/fd/${dir}/report.json`, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
  fs.closeSync(dir);
  let data;
  try {
    const stat = fs.fstatSync(fd);
    if (!stat.isFile() || stat.nlink !== 1 || !stat.size || stat.size > 10_000_000) {
      fail("invalid Vitest report file");
    }
    data = Buffer.alloc(stat.size);
    let offset = 0;
    while (offset < data.length) {
      const count = fs.readSync(fd, data, offset, data.length - offset, offset);
      if (!count) fail("truncated Vitest report");
      offset += count;
    }
    const after = fs.fstatSync(fd);
    if (after.size !== stat.size || after.ctimeMs !== stat.ctimeMs || after.nlink !== 1) {
      fail("Vitest report changed while being read");
    }
  } finally {
    fs.closeSync(fd);
  }
  writeEvidence("vitest-report.json", data);
  if (policy.test_files.length === 0) process.exit(0);
}
const perFile = {};
const tap = [];
for (const relative of policy.test_files) {
  const candidate = path.resolve("/workspace/target", relative);
  if (!candidate.startsWith("/workspace/target/") || !fs.statSync(candidate).isFile()) {
    fail(`declared Node test file is unavailable: ${relative}`);
  }
  const result = spawnSync(
    process.execPath,
    ["--test", "--test-reporter=tap", candidate],
    {
      cwd: "/workspace/target",
      encoding: "utf8",
      env: {
        CI: "true",
        HOME: "/tmp",
        NODE_PATH: "/workspace/target/node_modules",
        PATH: process.env.PATH,
      },
      maxBuffer: 10_000_000,
      timeout: 1_800_000,
    },
  );
  tap.push(`### ${relative}\n${result.stdout}${result.stderr}`);
  if (result.error || result.status !== 0) {
    fail(`declared Node test file failed: ${relative}`);
  }
  perFile[relative] = counts(result.stdout);
}
const totals = { tests: 0, passed: 0, failed: 0, skipped: 0, todo: 0 };
for (const value of Object.values(perFile)) {
  for (const key of Object.keys(totals)) totals[key] += value[key];
}
const summary = {
  schema_version: 1,
  adapter: "node-test",
  test_files: policy.test_files,
  totals,
  per_file: perFile,
  status: "passed",
};
writeEvidence("node-test.tap", tap.join("\n"));
writeEvidence("node-test-summary.json", `${JSON.stringify(summary, null, 2)}\n`);
