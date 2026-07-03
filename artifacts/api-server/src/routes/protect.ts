import { Router, type IRouter, type Request, type Response, type NextFunction } from "express";
import multer from "multer";
import fs from "node:fs/promises";
import path from "node:path";
import { jobsRoot } from "../lib/paths";
import { createJob, getJob } from "../lib/jobs";
import { runProtection } from "../lib/protect";

const router: IRouter = Router();

const MAX_SIZE = 200 * 1024 * 1024;
const uploadTmp = path.join(jobsRoot, "_uploads");

const storage = multer.diskStorage({
  destination: (_req, _file, cb) => {
    fs.mkdir(uploadTmp, { recursive: true })
      .then(() => cb(null, uploadTmp))
      .catch((err) => cb(err as Error, uploadTmp));
  },
  filename: (_req, _file, cb) => {
    cb(null, `${Date.now()}-${Math.random().toString(36).slice(2)}.apk`);
  },
});
const upload = multer({ storage, limits: { fileSize: MAX_SIZE } });

function uploadApk(req: Request, res: Response, next: NextFunction): void {
  upload.single("apk")(req, res, (err: unknown) => {
    if (err) {
      const e = err as { code?: string; message?: string };
      const message =
        e.code === "LIMIT_FILE_SIZE"
          ? "APK is too large (maximum 200 MB)"
          : e.message || "Upload failed";
      res.status(400).json({ error: message });
      return;
    }
    next();
  });
}

async function isZip(filePath: string): Promise<boolean> {
  const head = Buffer.alloc(4);
  const fh = await fs.open(filePath, "r");
  try {
    await fh.read(head, 0, 4, 0);
  } finally {
    await fh.close();
  }
  // APKs are ZIP archives — they must start with the "PK" local file header.
  return head[0] === 0x50 && head[1] === 0x4b;
}

router.post("/protect", uploadApk, async (req, res) => {
  const file = req.file;
  if (!file) {
    res.status(400).json({ error: "No APK file was uploaded" });
    return;
  }

  const reject = async (message: string): Promise<void> => {
    await fs.rm(file.path, { force: true }).catch(() => undefined);
    res.status(400).json({ error: message });
  };

  if (!file.originalname.toLowerCase().endsWith(".apk")) {
    await reject("File must be an .apk");
    return;
  }
  if (!(await isZip(file.path))) {
    await reject("This does not look like a valid APK file");
    return;
  }

  const job = createJob(file.originalname, file.size);
  const dir = path.join(jobsRoot, job.id);
  await fs.mkdir(dir, { recursive: true });
  const inputPath = path.join(dir, "input.apk");
  await fs.rename(file.path, inputPath);

  void runProtection(job, inputPath, req.log);

  res.json({ jobId: job.id });
});

router.get("/jobs/:id", (req, res) => {
  const job = getJob(req.params.id);
  if (!job) {
    res.status(404).json({ error: "Job not found" });
    return;
  }
  const { downloadPath: _downloadPath, createdAt: _createdAt, ...publicJob } = job;
  res.json(publicJob);
});

router.get("/jobs/:id/download", (req, res) => {
  const job = getJob(req.params.id);
  if (!job || job.status !== "done" || !job.downloadPath) {
    res.status(404).json({ error: "Protected APK is not ready" });
    return;
  }
  const base = job.originalName.replace(/\.apk$/i, "");
  res.download(job.downloadPath, `${base}-protected.apk`);
});

export default router;
