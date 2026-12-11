import { fork } from "node:child_process";
import { randomUUID } from "node:crypto";
import { appendFileSync, closeSync, fstatSync, mkdirSync, openSync, readFileSync, renameSync, rmSync,
  statSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { verifyRelease } from "./relay-release.mjs";

const bundledRevision = 5;
const workerFlag = "--osmium-relay-worker";
const replaceExitCode = 75;
const trialMs = 60_000;
const maxStateBytes = 280 * 1024;
const watchdogIntervalMs = 10_000;
const watchdogTimeoutMs = 45_000;

function recordExit(directory, event) {
  const path = resolve(directory, "relay-exit.log");
  const line = JSON.stringify({ at: new Date().toISOString(), ...event });
  console.warn(`[relay-exit] ${line}`);
  try {
    if ((statSync(path, { throwIfNoEntry: false })?.size ?? 0) >= 1_048_576) renameSync(path, `${path}.1`);
    appendFileSync(path, `${line}\n`, { mode: 0o600 });
  } catch { console.warn("[relay-exit] Could not write the exit log"); }
}

function readState(path) {
  const file = openSync(path, "r");
  try {
    const stats = fstatSync(file);
    if (!stats.isFile() || stats.size > maxStateBytes) throw new Error("Invalid update state");
    const raw = JSON.parse(readFileSync(file, "utf8"));
    const current = verifyRelease(raw.current), previous = verifyRelease(raw.previous), pending = verifyRelease(raw.pending);
    if (!Number.isSafeInteger(raw.highest) || raw.highest < 0 ||
        (raw.current && !current) || (raw.previous && !previous) || (raw.pending && !pending) ||
        [current, previous, pending].some(release => release && release.revision > raw.highest)) {
      throw new Error("Invalid update state");
    }
    const newerThanBundle = release => release?.revision > bundledRevision ? release : null;
    return { highest: Math.max(bundledRevision, raw.highest), current: newerThanBundle(current),
      previous: newerThanBundle(previous), pending: newerThanBundle(pending) };
  } finally {
    closeSync(file);
  }
}

function saveState(path, state) {
  const temporary = `${path}.${randomUUID()}.tmp`;
  try {
    writeFileSync(temporary, JSON.stringify(state), { flag: "wx", mode: 0o600, flush: true });
    renameSync(temporary, path);
  } finally {
    rmSync(temporary, { force: true });
  }
}

function send(child, message) {
  if (child.connected) child.send(message, () => {});
}

function supervise(entry, env) {
  const directory = resolve(env.RELAY_DATA_DIR ?? "data");
  const path = resolve(directory, "update-state.json");
  let enabled = env.RELAY_AUTO_UPDATE !== "false";
  let state = { highest: bundledRevision, current: null, previous: null, pending: null };
  try {
    mkdirSync(directory, { recursive: true, mode: 0o700 });
    state = readState(path);
  } catch (error) {
    if (error.code !== "ENOENT") {
      enabled = false;
      console.error("[relay-update] Update state unavailable");
    }
  }

  let child, stopping = false, stopSignal;
  function save(next) {
    try {
      saveState(path, next);
      state = next;
      return true;
    } catch {
      enabled = false;
      console.error("[relay-update] Unable to save update state");
      return false;
    }
  }

  function launch(usePending = false) {
    const candidate = usePending && enabled ? state.pending : null;
    const trial = candidate && save({ ...state, pending: null }) ? candidate : null;
    const release = trial ?? state.current;
    const revision = release?.revision ?? bundledRevision;
    let confirmed = false;
    let killTimer;
    let exitReason, errorCode;
    let lastReply = performance.now();
    const worker = fork(entry, [workerFlag], { env, execArgv: [] });
    child = worker;
    const probation = trial && setTimeout(() => {
      exitReason = "update_probation_timeout";
      worker.kill("SIGTERM");
      killTimer = setTimeout(() => worker.kill("SIGKILL"), 3000);
    }, trialMs);
    const watchdog = setInterval(() => {
      if (stopping || killTimer) return;
      if (performance.now() - lastReply >= watchdogTimeoutMs) {
        exitReason = "watchdog_unresponsive";
        worker.kill("SIGTERM");
        killTimer = setTimeout(() => worker.kill("SIGKILL"), 3000);
      } else {
        send(worker, { type: "watchdog_ping" });
      }
    }, watchdogIntervalMs).unref();
    send(worker, { type: "launch", release, enabled, highest: state.highest });
    worker.on("error", () => { exitReason ??= "worker_process_error"; });
    worker.on("message", message => {
      if (stopping) return;
      if (message.type === "watchdog_pong") {
        lastReply = performance.now();
      } else if (message.type === "startup_failed") {
        exitReason ??= "worker_startup_failed";
      } else if (message.type === "exit_reason" && message.reason === "listener_error") {
        exitReason ??= message.reason;
        if (typeof message.errorCode === "string" && /^[A-Z0-9_]{2,40}$/.test(message.errorCode)) errorCode = message.errorCode;
      } else if (message.type === "healthy" && trial && !killTimer && !confirmed) {
        confirmed = save({ ...state, current: trial, previous: state.current });
        if (confirmed) {
          clearTimeout(probation);
          console.log(`[relay-update] Confirmed revision ${revision}`);
        } else {
          exitReason = "update_state_write_failed";
          worker.kill("SIGTERM");
        }
      } else if (message.type === "offer" && enabled && (!trial || confirmed)) {
        const offer = verifyRelease(message.release);
        if (!offer || offer.revision <= state.highest) return;
        if (save({ ...state, highest: offer.revision, pending: offer })) {
          console.log(`[relay-update] Staged revision ${offer.revision}`);
          send(worker, { type: "staged", highest: offer.revision });
        }
      }
    });
    worker.once("close", (code, signal) => {
      clearTimeout(probation);
      clearTimeout(killTimer);
      clearInterval(watchdog);
      recordExit(directory, { process: "worker", revision, code, signal,
        reason: stopSignal ? "service_stop" : exitReason ?? (code === replaceExitCode ? "update_restart" :
          signal ? "worker_signal" : code === 0 ? "unexpected_worker_exit" : "worker_failure"),
        ...(stopSignal && { requestedSignal: stopSignal }), ...(errorCode && { errorCode }) });
      if (stopping) return;
      if (trial && !confirmed) {
        console.warn(`[relay-update] Reverted revision ${revision}`);
        return launch();
      }
      if (enabled && code === replaceExitCode && state.pending) return launch(true);
      if (release && (signal || code !== 0)) {
        console.warn(`[relay-update] Reverted revision ${revision}`);
        const fallback = { ...state, current: state.previous, previous: null };
        if (!save(fallback)) state = fallback;
        return launch();
      }
      process.exitCode = code || 1;
    });
  }

  function stop(signal) {
    stopping = true;
    stopSignal = signal;
    if (child?.pid && child.exitCode === null && child.signalCode === null) {
      child.kill("SIGTERM");
      const timeout = setTimeout(() => child.kill("SIGKILL"), 3000);
      child.once("close", () => clearTimeout(timeout));
    }
  }
  process.once("SIGINT", () => stop("SIGINT"));
  process.once("SIGTERM", () => stop("SIGTERM"));
  process.once("exit", code => recordExit(directory, { process: "supervisor", code,
    reason: stopSignal ? "service_stop" : "worker_stopped", ...(stopSignal && { requestedSignal: stopSignal }) }));
  launch(true);
}

export function runRelay(entry, startNode, env) {
  if (process.argv[2] !== workerFlag || !process.send) return supervise(entry, env);
  process.on("message", message => {
    if (message.type === "watchdog_ping") send(process, { type: "watchdog_pong" });
  });
  process.on("uncaughtExceptionMonitor", error => recordExit(resolve(env.RELAY_DATA_DIR ?? "data"), {
    process: "worker", reason: "uncaught_exception",
    ...(typeof error?.code === "string" && /^[A-Z0-9_]{2,40}$/.test(error.code) && { errorCode: error.code })
  }));
  process.on("disconnect", () => process.kill(process.pid, "SIGTERM"));
  process.once("message", async ({ type, release, enabled, highest }) => {
    if (type !== "launch") return process.exit(1);
    try {
      if (release) {
        const verified = verifyRelease(release);
        if (!verified) throw new Error("Release verification failed");
        ({ startNode } = await import(`data:text/javascript;base64,${verified.source}`));
      }
      let staged = false;
      const revision = release?.revision ?? bundledRevision;
      process.on("message", message => {
        if (message.type === "staged") {
          highest = message.highest;
          staged = true;
        }
      });
      console.log(`[relay-update] Starting revision ${revision}`);
      startNode(env, {
        revision,
        floor: () => enabled ? highest : undefined,
        offer: message => {
          const offer = enabled && verifyRelease(message);
          if (offer && offer.revision > highest) send(process, { type: "offer", release: offer });
        },
        healthy: () => send(process, { type: "healthy" }),
        restartPending: () => staged,
        reportExit: (reason, errorCode, complete) => {
          if (process.connected) process.send({ type: "exit_reason", reason, errorCode }, complete);
          else complete();
        },
        replaceExitCode
      });
    } catch {
      console.error("[community-relay] Cannot start worker");
      if (process.connected) process.send({ type: "startup_failed" }, () => process.exit(1));
      else process.exit(1);
    }
  });
}
