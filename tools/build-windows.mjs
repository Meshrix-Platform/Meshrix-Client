#!/usr/bin/env node

import { copyVerifiedBuildOutput, publicDependencyEvidence, stageWorkspace, validateToolchainMount } from "./build-linux.mjs";
import { nativeTargets } from "./native-release-config.mjs";
import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync } from "node:fs";
import {
  access,
  chmod,
  mkdir,
  mkdtemp,
  readFile,
  realpath,
  rename,
  rm,
  writeFile,
} from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const scriptPath = fileURLToPath(import.meta.url);
const toolsDir = path.dirname(scriptPath);
const nativeDir = path.resolve(toolsDir, "..");
const repoRoot = nativeDir;
const targetRoot = path.join(nativeDir, "target");
const buildRoot = path.join(targetRoot, "windows-build");
const cargoTargetDir = path.join(buildRoot, "cargo-target");
const cargoHome = path.join(buildRoot, "cargo-home");
const outputRoot = path.join(nativeDir, "dist", "windows");

// Toolchain pins and the build matrix are shared configuration: every
// builder, packager and verifier validates and consumes the same file.

const HOST_ARCH_ALIASES = {
  x64: "x86_64",
};

const targetMatrix = nativeTargets("windows");

function printHelp() {
  process.stdout.write(
    [
      "Build the Meshrix Entry Windows CLI and GUI binaries for x86_64.",
      "",
      "Usage: node tools/build-windows.mjs",
      "",
      "The command compiles on the local Windows host with cargo and writes",
      "build-manifest.json plus the two binaries under dist/windows.",
      "Packaging is separate. The MSVC Rust target is installed through rustup",
      "when missing. Cargo dependencies resolve from crates.io exactly as pinned",
      "in Cargo.lock.",
      "",
      "Compilation executes third-party build scripts and proc macros, so this",
      "entry refuses to run on an ordinary workstation. Run it on a disposable",
      "or isolated build host (VM, sandbox, or dedicated builder) and attest to",
      "that boundary with MESH_RELEASE_ISOLATED_HOST=1.",
      "",
    ].join("\n"),
  );
}

function run(command, args, options = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, {
      cwd: options.cwd ?? repoRoot,
      env: options.env ?? process.env,
      stdio: options.stdio ?? "inherit",
    });
    child.once("error", reject);
    child.once("close", (code, signal) => {
      if (code === 0) {
        resolve();
        return;
      }
      reject(
        new Error(
          `${command} exited with ${signal ? `signal ${signal}` : `status ${code}`}`,
        ),
      );
    });
  });
}

function capture(command, args, options = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, {
      cwd: options.cwd ?? repoRoot,
      env: options.env ?? process.env,
      stdio: ["ignore", "pipe", "inherit"],
    });
    let stdout = "";
    child.stdout.setEncoding("utf8");
    child.stdout.on("data", (chunk) => {
      stdout += chunk;
    });
    child.once("error", () => reject(new Error(`${command}_unavailable`)));
    child.once("close", (code, signal) => {
      if (code === 0) {
        resolve(stdout.trim());
        return;
      }
      reject(
        new Error(
          `${command} exited with ${signal ? `signal ${signal}` : `status ${code}`}`,
        ),
      );
    });
  });
}

async function requirePath(filePath, description) {
  try {
    await access(filePath);
  } catch {
    throw new Error(`build_output_missing:${description}`);
  }
}

function hostArchitecture() {
  if (process.platform !== "win32") throw new Error("The Windows build requires a Windows host.");
  const hostArch = HOST_ARCH_ALIASES[process.arch];
  if (!hostArch) throw new Error(`The Windows build requires an x86_64 host; this host reports ${process.arch}.`);
  return hostArch;
}
async function hostEnvironment(hostArch, toolchain, cwd) {
  const options = { cwd, env: toolchain.env };
  const cargo = await capture(toolchain.cargo, ["--version"], options);
  const rustc = await capture(toolchain.rustc, ["--version"], options);
  return { hostArch, cargo, rustc };
}

async function ensureRustTargets(env, cwd) {
  const installed = new Set(
    (await capture("rustup", ["target", "list", "--installed"], { env, cwd }))
      .split(/\r?\n/u)
      .map((line) => line.trim())
      .filter(Boolean),
  );
  const missing = targetMatrix
    .map((target) => target.rustTarget)
    .filter((rustTarget, index, all) => all.indexOf(rustTarget) === index && !installed.has(rustTarget));
  for (const rustTarget of missing) {
    await run("rustup", ["target", "add", rustTarget], { env, cwd });
  }
}

// `cargo build` executes third-party build scripts and proc macros. The child
// receives an allowlisted environment, an isolated CARGO_HOME and a dedicated
// build HOME, so host credentials and the invoking user's profile directory
// never reach dependency code. USERPROFILE is deliberately not passed: the
// MSVC linker resolves through the registry/vswhere, rustup resolves through
// RUSTUP_HOME, and build code that wants a home directory can only observe
// the isolated state below.
const CARGO_ENV_PASSTHROUGH = [
  "PATH",
  "SystemRoot",
  "SystemDrive",
  "ProgramFiles",
  "ProgramFiles(x86)",
  "RUSTUP_HOME",
  "CARGO",
  "RUSTC",
  "RUSTFLAGS",
  "CC",
  "CXX",
];

const buildHome = path.join(buildRoot, "build-home");
const buildTmp = path.join(buildRoot, "build-tmp");

function cargoEnvironment() {
  const env = { TEMP: buildTmp, TMP: buildTmp, HOME: buildHome };
  for (const key of CARGO_ENV_PASSTHROUGH) {
    if (process.env[key]) env[key] = process.env[key];
  }
  env.CARGO_HOME = cargoHome;
  env.CARGO_TARGET_DIR = cargoTargetDir;
  // rustup proxies need the toolchain directory; a default install records it
  // under the real user profile, so derive RUSTUP_HOME from there without
  // exporting USERPROFILE itself.
  if (!env.RUSTUP_HOME && process.env.USERPROFILE && existsSync(path.join(process.env.USERPROFILE, ".rustup"))) {
    env.RUSTUP_HOME = path.join(process.env.USERPROFILE, ".rustup");
  }
  return env;
}

export async function resolveRustToolchain(env, cwd, {
  captureCommand = capture,
  resolvePath = realpath,
  validateDirectory = validateToolchainMount,
} = {}) {
  const tools = {};
  for (const name of ["cargo", "rustc"]) {
    const selected = String(await captureCommand("rustup", ["which", name], { env, cwd })).trim();
    if (!path.isAbsolute(selected)) throw new Error(`rust_toolchain_path_invalid:${name}`);
    tools[name] = await resolvePath(selected);
  }
  const directories = [...new Set([path.dirname(tools.rustc), path.dirname(tools.cargo)])];
  for (const directory of directories) validateDirectory(directory);
  return {
    ...tools,
    env: {
      ...env,
      RUSTC: tools.rustc,
      PATH: [...new Set([...directories, ...String(env.PATH || "").split(path.delimiter).filter(Boolean)])].join(path.delimiter),
    },
  };
}

// `cargo build` executes third-party build scripts and proc macros. The
// network is therefore used only by `cargo fetch`, which downloads the
// locked crates without running dependency code; compilation then runs
// `--offline`. The outer entry refuses unsandboxed hosts outright: the
// boundary is the operator-attested isolated host, plus the allowlisted
// environment and isolated build state here.
async function buildAllTargets(env, stagedNativeDir, cargoBinary) {
  const buildOrder = [
    targetMatrix.find((target) => target.component === "cli"),
    targetMatrix.find((target) => target.component === "gui"),
  ];
  for (const target of buildOrder) {
    await run(cargoBinary, [
      "build",
      "--manifest-path", path.join(stagedNativeDir, "Cargo.toml"),
      "-p", target.packageName,
      "--release",
      "--locked",
      "--offline",
      "--target", target.rustTarget,
    ], { env, cwd: stagedNativeDir });
  }
}

async function stageOutputs(runId, environment, publicDependencies) {
  const stageRoot = path.join(buildRoot, `stage-${runId}`);
  const stagedBin = path.join(stageRoot, "bin");
  await rm(stageRoot, { recursive: true, force: true });
  await mkdir(stagedBin, { recursive: true });

  const artifacts = [];
  for (const target of targetMatrix) {
    const cargoBinary = path.join(
      cargoTargetDir,
      target.rustTarget,
      "release",
      `${target.binaryName}.exe`,
    );
    await requirePath(cargoBinary, `${target.rustTarget} build output`);

    const relativeBinary = target.binaryPath;
    const stagedBinary = path.join(stageRoot, ...relativeBinary.split("/"));
    await mkdir(path.dirname(stagedBinary), { recursive: true });
    await copyVerifiedBuildOutput(cargoBinary, stagedBinary, cargoTargetDir);
    // POSIX executable bits do not exist on Windows; the .exe extension is
    // the executable marker and chmod is only meaningful elsewhere.
    if (process.platform !== "win32") await chmod(stagedBinary, 0o755);

    artifacts.push({
      component: target.component,
      arch: target.arch,
      rustTarget: target.rustTarget,
      binary: relativeBinary,
      libc: target.libc,
      buildSource: "public-registry-locked",
    });
  }

  await writeFile(
    path.join(stageRoot, "build-manifest.json"),
    `${JSON.stringify(
      {
        schemaVersion: 1,
        lockSha256: createHash("sha256").update(await readFile(path.join(nativeDir, "Cargo.lock"))).digest("hex"),
        dependencies: publicDependencies,
        builder: {
          system: "host-cargo",
          platform: "windows/amd64",
          host: `${environment.hostArch}-pc-windows-msvc`,
          cargo: environment.cargo,
          rustc: environment.rustc,
        },
        artifacts,
      },
      null,
      2,
    )}\n`,
    "utf8",
  );
  return { stageRoot, stagedBin };
}

async function publishOutputs({ stageRoot, stagedBin }) {
  await mkdir(outputRoot, { recursive: true });
  const currentBin = path.join(outputRoot, "bin");
  const backupBin = path.join(outputRoot, ".bin-previous-windows-build");
  const stagedManifest = path.join(stageRoot, "build-manifest.json");
  const manifest = path.join(outputRoot, "build-manifest.json");
  let backedUp = false;

  await rm(backupBin, { recursive: true, force: true });
  try {
    try {
      await access(currentBin);
      await rename(currentBin, backupBin);
      backedUp = true;
    } catch (error) {
      if (error.code !== "ENOENT") throw error;
    }

    await rename(stagedBin, currentBin);
    await rename(stagedManifest, manifest);
    await rm(backupBin, { recursive: true, force: true });
  } catch (error) {
    await rm(currentBin, { recursive: true, force: true });
    if (backedUp) await rename(backupBin, currentBin);
    throw error;
  }
}

async function main() {
  const args = process.argv.slice(2);
  if (args.length === 1 && ["--help", "-h"].includes(args[0])) {
    printHelp();
    return;
  }
  if (args.length > 0) {
    throw new Error("This build entry does not accept options; use --help for usage.");
  }
  // `cargo build` executes third-party build scripts and proc macros on this
  // host. Refuse to run on an ordinary workstation: the operator must attest
  // that this machine is a disposable or isolated build environment (VM,
  // sandbox, or dedicated builder) before dependency code may execute here.
  if (process.env.MESH_RELEASE_ISOLATED_HOST !== "1") {
    throw new Error(
      "windows_build_unsandboxed_host: compilation executes third-party build scripts and proc macros; " +
        "run on a disposable or isolated build host (VM, sandbox, or dedicated builder) " +
        "and set MESH_RELEASE_ISOLATED_HOST=1 to attest to that boundary.",
    );
  }

  const hostArch = hostArchitecture();

  await mkdir(targetRoot, { recursive: true });
  await mkdir(buildHome, { recursive: true });
  await mkdir(buildTmp, { recursive: true });
  // Dependency code sees only tracked sources: the staged copy excludes
  // ignored paths such as target/, dist/ and local-only files. The GUI build
  // script also reads the shared assets/ tree, so it is staged alongside.
  // The stage lives outside the repository because Cargo merges .cargo
  // configuration from every ancestor of its working directory — a stage
  // inside the checkout would silently inherit the real tree's config.
  const stagedRoot = await mkdtemp(path.join(os.tmpdir(), "meshrix-windows-src-"));
  const stagedSourceDir = path.join(stagedRoot, "src");
  const stagedNativeDir = stagedSourceDir;
  const env = cargoEnvironment();
  try {
    await mkdir(stagedSourceDir, { recursive: true });
    await stageWorkspace(stagedSourceDir, ["."], repoRoot);
    await ensureRustTargets(env, stagedNativeDir);
    const toolchain = await resolveRustToolchain(env, stagedNativeDir);
    const buildEnv = toolchain.env;
    const environment = await hostEnvironment(hostArch, toolchain, stagedNativeDir);
    // Download the locked crates first: fetching executes no dependency
    // code, so it is the only phase allowed to use the network. Everything
    // after this line runs --offline.
    await run(toolchain.cargo, ["fetch", "--locked"], { cwd: stagedNativeDir, env: buildEnv });
    process.stdout.write(
      `Windows builder: local ${environment.hostArch} host (${environment.rustc}); target x86_64-pc-windows-msvc.\n`,
    );
    await buildAllTargets(buildEnv, stagedNativeDir, toolchain.cargo);

    const runId = `${Date.now()}-${process.pid}`;
    const publicDependencies = publicDependencyEvidence(JSON.parse(await capture(toolchain.cargo, ["metadata", "--locked", "--offline", "--format-version", "1"], { cwd: stagedNativeDir, env: buildEnv })));
    const staged = await stageOutputs(runId, environment, publicDependencies);
    try {
      await publishOutputs(staged);
    } finally {
      await rm(staged.stageRoot, { recursive: true, force: true });
    }
  } finally {
    await rm(stagedRoot, { recursive: true, force: true });
  }

  process.stdout.write(`Windows binaries and manifest written under ${path.relative(repoRoot, outputRoot)}.\n`);
}

if (process.argv[1] && path.resolve(process.argv[1]) === scriptPath) {
  main().catch((error) => {
    const message = error instanceof Error ? error.message : "native_windows_build_failed";
    process.stderr.write(`${message.replace(/(?:[A-Za-z]:[\\/][^\s]+|(?:\/Users\/|\/home\/|\/private\/|\/tmp\/)[^\s]+)/gu, "<path>")}\n`);
    process.exitCode = 1;
  });
}
