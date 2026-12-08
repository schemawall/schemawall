import fs from "node:fs";
import { fileURLToPath } from "node:url";
import { Worker } from "node:worker_threads";
import type { AccessMatrixRow, Finding, SqlMigrationFile } from "../types.js";
import type { AnalyzeWorkerOutput, WorkerInput } from "./pglite-worker.js";

const DEFAULT_TIMEOUT_MS = 8000;

export interface PgliteAnalyzeOptions {
  timeoutMs?: number;
  changedTables?: string[];
  allowedPublicTables?: string[];
}

export interface PgliteRlsResult {
  findings: Finding[];
  verifiedTables: string[];
  unverifiedTables: string[];
  accessMatrix: AccessMatrixRow[];
  skippedExtensions: string[];
  engineWarnings: string[];
  timedOut: boolean;
}

function loadInitialBootstrapSnapshot(): Uint8Array | null {
  try {
    const snapshotPath = fileURLToPath(new URL("./bootstrap-snapshot.tar.gz", import.meta.url));
    if (fs.existsSync(snapshotPath)) {
      return new Uint8Array(fs.readFileSync(snapshotPath));
    }
  } catch {
    // Pre-baked snapshot is an optimization only; fall back to runtime bootstrap if missing.
  }
  return null;
}

let cachedSnapshot: Uint8Array | null = loadInitialBootstrapSnapshot();

function resolveWorkerUrl(): URL {
  const jsUrl = new URL("./pglite-worker.js", import.meta.url);
  if (fs.existsSync(fileURLToPath(jsUrl))) {
    return jsUrl;
  }
  return new URL("./pglite-worker.ts", import.meta.url);
}

function runWorkerWithTimeout<T>(input: WorkerInput, timeoutMs: number): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const worker = new Worker(resolveWorkerUrl(), {
      workerData: input,
      env: {},
      execArgv: [],
    });

    let settled = false;
    const finish = (cb: () => void): void => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      void worker.terminate().catch(() => undefined).finally(cb);
    };

    const timer = setTimeout(() => {
      finish(() => reject(new Error(`PGlite worker exceeded hard timeout of ${timeoutMs}ms`)));
    }, timeoutMs);
    timer.unref();

    worker.on("message", (msg: { ok: boolean; result?: T; snapshot?: T; error?: string }) => {
      if (msg.ok) {
        finish(() => resolve((msg.result ?? msg.snapshot) as T));
      } else {
        finish(() => reject(new Error(msg.error ?? "PGlite worker returned an error")));
      }
    });

    worker.on("error", (err) => {
      finish(() => reject(err));
    });

    worker.on("exit", (code) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      reject(new Error(`PGlite worker exited unexpectedly with code ${code}`));
    });
  });
}

/**
 * Runs ephemeral PostgreSQL migration application and CRUD RLS penetration tests inside an isolated
 * disposable `worker_threads` worker (`env: {}`, zero inherited secrets) with a hard termination timeout.
 * Engine crashes or timeouts fail open with a warning so developers are never falsely blocked.
 */
export async function analyzeRlsWithPglite(
  migrations: SqlMigrationFile[],
  options: PgliteAnalyzeOptions = {},
): Promise<PgliteRlsResult> {
  if (migrations.length === 0) {
    return {
      findings: [],
      verifiedTables: [],
      unverifiedTables: [],
      accessMatrix: [],
      skippedExtensions: [],
      engineWarnings: [],
      timedOut: false,
    };
  }

  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;

  try {
    const workerOut = await runWorkerWithTimeout<AnalyzeWorkerOutput>(
      {
        mode: "analyze",
        migrations,
        bootstrapSnapshot: cachedSnapshot,
        captureBootstrapSnapshot: cachedSnapshot === null,
        changedTables: options.changedTables,
        allowedPublicTables: options.allowedPublicTables,
      },
      timeoutMs,
    );

    if (
      cachedSnapshot === null &&
      workerOut.bootstrapSnapshot &&
      workerOut.bootstrapSnapshot.byteLength > 0
    ) {
      cachedSnapshot = workerOut.bootstrapSnapshot;
    }

    return {
      findings: workerOut.findings,
      verifiedTables: workerOut.verifiedTables,
      unverifiedTables: workerOut.unverifiedTables,
      accessMatrix: workerOut.accessMatrix,
      skippedExtensions: workerOut.skippedExtensions,
      engineWarnings: workerOut.engineWarnings,
      timedOut: false,
    };
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    const timedOut = msg.includes("hard timeout");
    const lastFile = migrations[migrations.length - 1]?.filename ?? "migrations";

    return {
      findings: [
        {
          id: timedOut ? "pglite-timeout" : "pglite-engine-error",
          severity: "warning",
          category: "db-migration",
          file: lastFile,
          title: timedOut
            ? `PGlite fail-open notice: sandbox exceeded ${timeoutMs}ms hard timeout`
            : "PGlite fail-open notice: isolated Postgres sandbox could not complete",
          detail: `${msg}. Static SQL and anti-bypass checks were still enforced.`,
          remediation:
            "Check for long-running migration statements (such as pg_sleep or massive data backfills).",
        },
      ],
      verifiedTables: [],
      unverifiedTables: [],
      accessMatrix: [],
      skippedExtensions: [],
      engineWarnings: [msg],
      timedOut,
    };
  }
}
