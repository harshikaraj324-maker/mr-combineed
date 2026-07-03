import { Router, type IRouter } from "express";
import express from "express";
import fs from "node:fs";
import path from "node:path";
import os from "node:os";

const router: IRouter = Router();

// Crash reports posted by protected APKs at runtime. Stored both in memory
// (for the live view) and appended to a file so they survive a quick restart.
const crashesFile = path.join(os.tmpdir(), "apkshield-crashes.log");

interface CrashReport {
  at: string;
  ip: string;
  body: string;
}

const recent: CrashReport[] = [];
const MAX = 200;

// Accept any content type as raw text (the stub posts text/plain).
const rawText = express.text({ type: () => true, limit: "2mb" });

router.post("/crash", rawText, (req, res) => {
  const body =
    typeof req.body === "string" && req.body.length > 0
      ? req.body
      : JSON.stringify(req.body ?? "");
  const report: CrashReport = {
    at: new Date().toISOString(),
    ip: req.ip ?? "",
    body,
  };
  recent.unshift(report);
  if (recent.length > MAX) recent.length = MAX;

  try {
    fs.appendFileSync(
      crashesFile,
      `\n===== ${report.at} (${report.ip}) =====\n${body}\n`,
    );
  } catch {
    // best effort
  }

  req.log.error({ crash: body }, "APK Shield runtime crash reported");
  res.json({ ok: true });
});

// Human-readable live view of the most recent crash reports.
router.get("/crashes", (_req, res) => {
  res.type("text/plain; charset=utf-8");
  if (recent.length === 0) {
    res.send("No crash reports yet.\n");
    return;
  }
  const out = recent
    .map((r) => `===== ${r.at} (${r.ip}) =====\n${r.body}`)
    .join("\n\n");
  res.send(out + "\n");
});

export default router;
