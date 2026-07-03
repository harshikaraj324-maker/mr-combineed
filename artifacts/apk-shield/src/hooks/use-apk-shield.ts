import { useMutation, useQuery } from "@tanstack/react-query";

export interface JobStatus {
  id: string;
  status: "queued" | "processing" | "done" | "error";
  stage: string;
  progress: number;
  originalName: string;
  originalSize: number;
  protectedSize: number | null;
  dexEncrypted: number | null;
  error: string | null;
}

export function useProtectApk() {
  return useMutation({
    mutationFn: async (file: File) => {
      const formData = new FormData();
      formData.append("apk", file);

      const response = await fetch("/api/protect", {
        method: "POST",
        body: formData,
      });

      if (!response.ok) {
        const errData = await response.json().catch(() => null);
        throw new Error(errData?.error || "Failed to upload APK");
      }

      const data = await response.json();
      return data.jobId as string;
    },
  });
}

export function useJobStatus(jobId: string | null) {
  return useQuery({
    queryKey: ["job", jobId],
    queryFn: async () => {
      if (!jobId) throw new Error("No job ID");
      const response = await fetch(`/api/jobs/${jobId}`);
      if (!response.ok) {
        throw new Error("Failed to fetch job status");
      }
      return (await response.json()) as JobStatus;
    },
    enabled: !!jobId,
    refetchInterval: (query) => {
      const data = query.state.data;
      if (data?.status === "queued" || data?.status === "processing") {
        return 1500;
      }
      return false;
    },
  });
}
