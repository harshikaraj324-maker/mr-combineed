export type JobStatus = "queued" | "processing" | "done" | "error";

export interface Job {
  id: string;
  status: JobStatus;
  stage: string;
  progress: number;
  originalName: string;
  originalSize: number;
  protectedSize: number | null;
  dexEncrypted: number | null;
  error: string | null;
  downloadPath: string | null;
  createdAt: number;
}

const jobs = new Map<string, Job>();

export function createJob(originalName: string, originalSize: number): Job {
  const id = `${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 10)}`;
  const job: Job = {
    id,
    status: "queued",
    stage: "Queued",
    progress: 0,
    originalName,
    originalSize,
    protectedSize: null,
    dexEncrypted: null,
    error: null,
    downloadPath: null,
    createdAt: Date.now(),
  };
  jobs.set(id, job);
  return job;
}

export function getJob(id: string): Job | undefined {
  return jobs.get(id);
}

export function listJobs(): Job[] {
  return [...jobs.values()];
}

export function deleteJob(id: string): void {
  jobs.delete(id);
}

export function updateJob(id: string, patch: Partial<Job>): void {
  const job = jobs.get(id);
  if (!job) return;
  jobs.set(id, { ...job, ...patch });
}
