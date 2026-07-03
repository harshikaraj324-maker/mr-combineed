import { execFile } from "node:child_process";
import { promisify } from "node:util";
import crypto from "node:crypto";
import fs from "node:fs/promises";
import path from "node:path";
import type { Logger } from "pino";
import { toolsDir, jobsRoot } from "./paths";
import { type Job, updateJob, listJobs, deleteJob } from "./jobs";

const execFileAsync = promisify(execFile);

// AES-128-CBC key/IV. These MUST match the constants compiled into the runtime
// loader (tools/stub-src/.../ProxyApplication.java -> tools/stub.dex).
const KEY = Buffer.from("ApkShieldKey1234", "latin1");
const IV = Buffer.from("ApkShieldIV00001", "latin1");
const PROXY = "com.apkshield.loader.ProxyApplication";

const APKTOOL = path.join(toolsDir, "apktool.jar");
const SIGNER = path.join(toolsDir, "uber-apk-signer.jar");
const STUB = path.join(toolsDir, "stub.dex");

async function java(args: string[], cwd?: string): Promise<void> {
  await execFileAsync("java", args, {
    cwd,
    maxBuffer: 64 * 1024 * 1024,
  });
}

function resolveAppName(rawName: string, pkg: string): string {
  if (rawName.startsWith(".")) return pkg + rawName;
  if (!rawName.includes(".")) return pkg + "." + rawName;
  return rawName;
}

async function patchManifest(manifestPath: string): Promise<void> {
  let manifest = await fs.readFile(manifestPath, "utf8");
  const pkg = manifest.match(/<manifest[^>]*\spackage="([^"]+)"/)?.[1] ?? "";

  // Matches both a normal opening tag (`<application ...>`) and a self-closing
  // one (`<application ... />`). Group 1 = attributes, group 2 = "/" if self-closing.
  const appTag = manifest.match(/<application\b([^>]*?)(\/?)>/);
  if (!appTag) {
    throw new Error("APK manifest has no <application> element");
  }

  let attrs = appTag[1];
  const selfClosing = appTag[2] === "/";
  const nameMatch = attrs.match(/android:name="([^"]*)"/);
  let originalApp = "";
  if (nameMatch) {
    originalApp = resolveAppName(nameMatch[1], pkg);
    attrs = attrs.replace(/android:name="[^"]*"/, `android:name="${PROXY}"`);
  } else {
    attrs = ` android:name="${PROXY}"` + attrs;
  }

  const metaData = `<meta-data android:name="apkshield.app" android:value="${originalApp}"/>`;
  const replacement = selfClosing
    ? `<application${attrs}>\n        ${metaData}\n    </application>`
    : `<application${attrs}>\n        ${metaData}`;

  // Function form avoids `$` in attrs/replacement being treated as a backreference.
  manifest = manifest.replace(appTag[0], () => replacement);

  await fs.writeFile(manifestPath, manifest);
}

// classes.dex, classes2.dex, classes3.dex ... must be ordered numerically.
// A lexicographic sort would place classes10.dex before classes2.dex.
function dexIndex(name: string): number {
  if (name === "classes.dex") return 1;
  return Number.parseInt(name.slice("classes".length), 10);
}

function cleanError(message: string): string {
  const trimmed = message.trim();
  if (!trimmed) return "Protection failed";
  // Surface the most relevant lines without dumping a full Java stack trace.
  const lines = trimmed.split("\n").map((l) => l.trim()).filter(Boolean);
  const relevant = lines.filter(
    (l) => /error|exception|fail|invalid|cannot|unable/i.test(l),
  );
  const picked = (relevant.length ? relevant : lines).slice(0, 3).join(" ");
  return picked.length > 400 ? picked.slice(0, 400) + "…" : picked;
}

export async function runProtection(
  job: Job,
  inputPath: string,
  logger: Logger,
): Promise<void> {
  const dir = path.join(jobsRoot, job.id);
  const decoded = path.join(dir, "decoded");

  try {
    updateJob(job.id, {
      status: "processing",
      stage: "Unpacking APK",
      progress: 15,
    });
    await java(["-jar", APKTOOL, "d", "-s", "-f", inputPath, "-o", decoded]);

    const entries = await fs.readdir(decoded);
    const dexFiles = entries
      .filter((f) => /^classes\d*\.dex$/.test(f))
      .sort((a, b) => dexIndex(a) - dexIndex(b));
    if (dexFiles.length === 0) {
      throw new Error("No DEX (code) files found in this APK");
    }

    updateJob(job.id, { stage: "Encrypting code", progress: 40 });
    const assetDir = path.join(decoded, "assets", "apkshield");
    await fs.mkdir(assetDir, { recursive: true });
    const names: string[] = [];
    for (let i = 0; i < dexFiles.length; i++) {
      const data = await fs.readFile(path.join(decoded, dexFiles[i]));
      const cipher = crypto.createCipheriv("aes-128-cbc", KEY, IV);
      const enc = Buffer.concat([cipher.update(data), cipher.final()]);
      const name = `d${i}`;
      await fs.writeFile(path.join(assetDir, name), enc);
      names.push(name);
      await fs.rm(path.join(decoded, dexFiles[i]));
    }
    await fs.writeFile(
      path.join(assetDir, "list.txt"),
      names.join("\n") + "\n",
    );

    updateJob(job.id, { stage: "Injecting loader", progress: 55 });
    await fs.copyFile(STUB, path.join(decoded, "classes.dex"));
    await patchManifest(path.join(decoded, "AndroidManifest.xml"));

    updateJob(job.id, { stage: "Repackaging", progress: 75 });
    const unsigned = path.join(dir, "unsigned.apk");
    await java(["-jar", APKTOOL, "b", decoded, "-o", unsigned]);

    updateJob(job.id, { stage: "Signing", progress: 90 });
    const signedDir = path.join(dir, "signed");
    await fs.mkdir(signedDir, { recursive: true });
    await java([
      "-jar",
      SIGNER,
      "-a",
      unsigned,
      "-o",
      signedDir,
      "--skipZipAlign",
    ]);
    const signedName = (await fs.readdir(signedDir)).find((f) =>
      f.endsWith(".apk"),
    );
    if (!signedName) {
      throw new Error("Signing step produced no APK");
    }
    const signedPath = path.join(signedDir, signedName);
    const protectedSize = (await fs.stat(signedPath)).size;

    updateJob(job.id, {
      status: "done",
      stage: "Done",
      progress: 100,
      protectedSize,
      dexEncrypted: names.length,
      downloadPath: signedPath,
    });

    // Free intermediates once protection succeeds; keep only the signed output
    // for download (removed later by the janitor).
    await fs.rm(inputPath, { force: true });
    await fs.rm(decoded, { recursive: true, force: true });
    await fs.rm(unsigned, { force: true });
  } catch (err: unknown) {
    const e = err as { stderr?: Buffer | string; message?: string };
    const raw =
      (e.stderr ? e.stderr.toString() : "") || e.message || "Protection failed";
    logger.error({ err }, "APK protection failed");
    updateJob(job.id, {
      status: "error",
      stage: "Failed",
      error: cleanError(raw),
    });
    // Nothing to download on failure — drop all artifacts immediately.
    await fs.rm(dir, { recursive: true, force: true }).catch(() => undefined);
  }
}

const JOB_TTL_MS = 60 * 60 * 1000;
let janitorStarted = false;

export function startJanitor(): void {
  if (janitorStarted) return;
  janitorStarted = true;
  const timer = setInterval(
    () => {
      const now = Date.now();
      for (const job of listJobs()) {
        if (now - job.createdAt > JOB_TTL_MS) {
          deleteJob(job.id);
          void fs
            .rm(path.join(jobsRoot, job.id), { recursive: true, force: true })
            .catch(() => undefined);
        }
      }
    },
    10 * 60 * 1000,
  );
  timer.unref();
}
