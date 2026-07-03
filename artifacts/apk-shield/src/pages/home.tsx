import { useState, useRef } from "react";
import { useProtectApk, useJobStatus } from "@/hooks/use-apk-shield";
import { UploadCloud, Shield, CheckCircle, AlertTriangle, FileBox, Lock, Download, RotateCcw } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Progress } from "@/components/ui/progress";
import { Card, CardContent, CardHeader, CardTitle, CardDescription, CardFooter } from "@/components/ui/card";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { useToast } from "@/hooks/use-toast";

function formatBytes(bytes: number) {
  if (bytes === 0) return '0 B';
  const k = 1024;
  const sizes = ['B', 'KB', 'MB', 'GB', 'TB'];
  const i = Math.floor(Math.log(bytes) / Math.log(k));
  return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
}

export default function Home() {
  const [file, setFile] = useState<File | null>(null);
  const [jobId, setJobId] = useState<string | null>(null);
  const fileInputRef = useRef<HTMLInputElement>(null);
  const { toast } = useToast();

  const protectMutation = useProtectApk();
  const { data: jobStatus, isError, error } = useJobStatus(jobId);

  const handleFileDrop = (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    const droppedFile = e.dataTransfer.files[0];
    if (droppedFile && droppedFile.name.endsWith(".apk")) {
      setFile(droppedFile);
    } else {
      toast({
        variant: "destructive",
        title: "Invalid file",
        description: "Please upload an .apk file.",
      });
    }
  };

  const handleFileSelect = (e: React.ChangeEvent<HTMLInputElement>) => {
    const selectedFile = e.target.files?.[0];
    if (selectedFile) {
      setFile(selectedFile);
    }
  };

  const handleProtect = () => {
    if (!file) return;
    protectMutation.mutate(file, {
      onSuccess: (id) => {
        setJobId(id);
      },
      onError: (err) => {
        toast({
          variant: "destructive",
          title: "Upload failed",
          description: err instanceof Error ? err.message : "Unknown error occurred.",
        });
      }
    });
  };

  const reset = () => {
    setFile(null);
    setJobId(null);
    protectMutation.reset();
  };

  const isUploading = protectMutation.isPending;
  const isProcessing = jobStatus?.status === "queued" || jobStatus?.status === "processing";
  const isDone = jobStatus?.status === "done";
  const isJobError = jobStatus?.status === "error" || isError;

  return (
    <div className="min-h-screen w-full tech-grid relative overflow-hidden flex flex-col items-center py-16 px-4 sm:px-8">
      {/* Background glow effects */}
      <div className="absolute top-[-20%] left-[-10%] w-[50%] h-[50%] bg-primary/20 blur-[150px] rounded-full pointer-events-none" />
      <div className="absolute bottom-[-20%] right-[-10%] w-[50%] h-[50%] bg-primary/10 blur-[150px] rounded-full pointer-events-none" />

      <div className="max-w-3xl w-full z-10 flex flex-col gap-12">
        {/* Header */}
        <header className="text-center flex flex-col items-center gap-4">
          <div className="bg-primary/10 p-4 rounded-2xl border border-primary/30 glow-primary mb-2">
            <Shield className="w-12 h-12 text-primary" />
          </div>
          <h1 className="text-4xl md:text-6xl font-bold tracking-tight text-white">
            APK <span className="text-primary">Shield</span>
          </h1>
          <p className="text-lg md:text-xl text-muted-foreground max-w-xl mx-auto leading-relaxed">
            Military-grade obfuscation for Android. Lock your code behind AES encryption in seconds.
          </p>
        </header>

        {/* Main Content Area */}
        <div className="w-full relative">
          {(!jobId && !isUploading) && (
            <Card className="border-border bg-card/80 backdrop-blur-xl animate-in fade-in zoom-in duration-500">
              <CardContent className="p-8 sm:p-12">
                <div 
                  className={`border-2 border-dashed rounded-2xl flex flex-col items-center justify-center p-12 transition-all duration-200 cursor-pointer
                    ${file ? 'border-primary bg-primary/5' : 'border-muted-foreground/30 hover:border-primary/50 hover:bg-muted/50'}
                  `}
                  onDragOver={(e) => e.preventDefault()}
                  onDrop={handleFileDrop}
                  onClick={() => !file && fileInputRef.current?.click()}
                  data-testid="dropzone"
                >
                  <input 
                    type="file" 
                    accept=".apk" 
                    className="hidden" 
                    ref={fileInputRef}
                    onChange={handleFileSelect}
                    data-testid="input-file"
                  />
                  
                  {file ? (
                    <div className="flex flex-col items-center text-center gap-4 animate-in zoom-in duration-300">
                      <div className="w-16 h-16 bg-primary/20 rounded-full flex items-center justify-center text-primary">
                        <FileBox className="w-8 h-8" />
                      </div>
                      <div>
                        <p className="text-lg font-medium text-white">{file.name}</p>
                        <p className="text-sm text-muted-foreground">{formatBytes(file.size)}</p>
                      </div>
                      <div className="flex gap-4 mt-4">
                        <Button variant="outline" onClick={(e) => { e.stopPropagation(); setFile(null); }} data-testid="button-cancel-file">
                          Cancel
                        </Button>
                        <Button 
                          className="bg-primary text-primary-foreground hover:bg-primary/90 glow-primary" 
                          onClick={(e) => { e.stopPropagation(); handleProtect(); }}
                          data-testid="button-protect"
                        >
                          <Lock className="w-4 h-4 mr-2" />
                          Protect APK
                        </Button>
                      </div>
                    </div>
                  ) : (
                    <div className="flex flex-col items-center text-center gap-4">
                      <div className="w-16 h-16 bg-muted rounded-full flex items-center justify-center text-muted-foreground">
                        <UploadCloud className="w-8 h-8" />
                      </div>
                      <div>
                        <p className="text-lg font-medium text-white">Drag & drop your .apk file</p>
                        <p className="text-sm text-muted-foreground mt-1">or click to browse</p>
                      </div>
                      <p className="text-xs text-muted-foreground/60 mt-4">Max file size: 200 MB</p>
                    </div>
                  )}
                </div>
              </CardContent>
            </Card>
          )}

          {(isUploading || isProcessing) && (
            <Card className="border-primary/50 bg-card/80 backdrop-blur-xl glow-primary animate-in fade-in zoom-in duration-500">
              <CardContent className="p-8 sm:p-12 flex flex-col items-center text-center gap-8">
                <div className="relative flex items-center justify-center w-24 h-24">
                  <div className="absolute inset-0 border-4 border-primary/20 rounded-full"></div>
                  <div className="absolute inset-0 border-4 border-primary rounded-full border-t-transparent animate-spin"></div>
                  <Shield className="w-10 h-10 text-primary animate-pulse" />
                </div>
                
                <div className="w-full max-w-md space-y-4">
                  <div className="flex justify-between items-end">
                    <p className="text-lg font-mono text-white font-semibold">
                      {isUploading ? "Uploading..." : jobStatus?.stage || "Initializing..."}
                    </p>
                    <p className="text-sm font-mono text-primary">
                      {isUploading ? "" : `${jobStatus?.progress || 0}%`}
                    </p>
                  </div>
                  <Progress value={isUploading ? undefined : jobStatus?.progress} className="h-2 bg-muted">
                    <div 
                      className="h-full bg-primary transition-all duration-300 ease-in-out" 
                      style={{ width: `${isUploading ? 100 : (jobStatus?.progress || 0)}%` }} 
                    />
                  </Progress>
                  <p className="text-xs text-muted-foreground font-mono text-left">
                    Target: {file?.name || jobStatus?.originalName || "Unknown"}
                  </p>

                  {!isUploading && (
                    <div className="mt-8 pt-6 border-t border-border/50 text-left">
                      <div className="space-y-3">
                        {["Unpacking APK", "Encrypting code", "Injecting loader", "Repackaging", "Signing"].map((stage, idx) => {
                          const stages = ["Unpacking APK", "Encrypting code", "Injecting loader", "Repackaging", "Signing", "Done"];
                          const currentStageIdx = jobStatus ? stages.indexOf(jobStatus.stage) : -1;
                          
                          let stageStatus = "pending"; // pending, current, done
                          if (currentStageIdx > idx) stageStatus = "done";
                          else if (currentStageIdx === idx) stageStatus = "current";

                          return (
                            <div key={stage} className="flex items-center gap-3">
                              <div className={`w-4 h-4 rounded-full flex items-center justify-center border-2 transition-colors duration-300 ${
                                stageStatus === "done" ? "border-primary bg-primary" : 
                                stageStatus === "current" ? "border-primary bg-transparent" : 
                                "border-muted bg-transparent"
                              }`}>
                                {stageStatus === "done" && <CheckCircle className="w-2.5 h-2.5 text-primary-foreground" />}
                                {stageStatus === "current" && <div className="w-1.5 h-1.5 rounded-full bg-primary animate-pulse" />}
                              </div>
                              <span className={`text-sm font-mono ${
                                stageStatus === "done" ? "text-muted-foreground line-through" : 
                                stageStatus === "current" ? "text-primary font-bold" : 
                                "text-muted-foreground/50"
                              }`}>
                                {stage}
                              </span>
                            </div>
                          );
                        })}
                      </div>
                    </div>
                  )}
                </div>
              </CardContent>
            </Card>
          )}

          {isDone && jobStatus && (
            <Card className="border-green-500/50 bg-card/80 backdrop-blur-xl shadow-[0_0_30px_-5px_rgba(34,197,94,0.2)] animate-in slide-in-from-bottom-8 fade-in duration-500">
              <CardHeader className="text-center pb-2">
                <div className="w-16 h-16 bg-green-500/20 rounded-full flex items-center justify-center text-green-500 mx-auto mb-4">
                  <CheckCircle className="w-8 h-8" />
                </div>
                <CardTitle className="text-2xl text-white">Protection Complete</CardTitle>
                <CardDescription className="text-base">Your APK has been successfully hardened and repackaged.</CardDescription>
              </CardHeader>
              <CardContent className="p-8">
                <div className="grid grid-cols-1 sm:grid-cols-3 gap-4 mb-8">
                  <div className="bg-muted/50 p-4 rounded-xl border border-border">
                    <p className="text-xs text-muted-foreground mb-1 uppercase tracking-wider">Original Size</p>
                    <p className="text-lg font-mono text-white">{formatBytes(jobStatus.originalSize)}</p>
                  </div>
                  <div className="bg-muted/50 p-4 rounded-xl border border-border">
                    <p className="text-xs text-muted-foreground mb-1 uppercase tracking-wider">Protected Size</p>
                    <p className="text-lg font-mono text-green-400">{formatBytes(jobStatus.protectedSize || 0)}</p>
                  </div>
                  <div className="bg-muted/50 p-4 rounded-xl border border-border">
                    <p className="text-xs text-muted-foreground mb-1 uppercase tracking-wider">Encrypted DEX</p>
                    <p className="text-lg font-mono text-white">{jobStatus.dexEncrypted || 0} Files</p>
                  </div>
                </div>
                
                <div className="flex flex-col sm:flex-row gap-4 justify-center">
                  <Button variant="outline" size="lg" onClick={reset} data-testid="button-protect-another">
                    Protect Another
                  </Button>
                  <Button 
                    className="bg-green-600 hover:bg-green-500 text-white shadow-[0_0_15px_-3px_rgba(34,197,94,0.5)]" 
                    size="lg"
                    asChild
                    data-testid="button-download"
                  >
                    <a href={`/api/jobs/${jobStatus.id}/download`}>
                      <Download className="w-5 h-5 mr-2" />
                      Download Hardened APK
                    </a>
                  </Button>
                </div>
              </CardContent>
            </Card>
          )}

          {isJobError && (
            <Card className="border-destructive/50 bg-card/80 backdrop-blur-xl shadow-[0_0_30px_-5px_rgba(239,68,68,0.2)] animate-in slide-in-from-bottom-8 fade-in duration-500">
               <CardHeader className="text-center">
                <div className="w-16 h-16 bg-destructive/20 rounded-full flex items-center justify-center text-destructive mx-auto mb-4">
                  <AlertTriangle className="w-8 h-8" />
                </div>
                <CardTitle className="text-2xl text-white">Protection Failed</CardTitle>
              </CardHeader>
              <CardContent className="p-8 text-center flex flex-col items-center">
                <p className="text-muted-foreground mb-6 max-w-md">
                  {jobStatus?.error || (error instanceof Error ? error.message : "An unknown error occurred during the protection process.")}
                </p>
                <Button variant="outline" className="border-destructive/30 hover:bg-destructive/10 text-destructive" onClick={reset} data-testid="button-try-again">
                  <RotateCcw className="w-4 h-4 mr-2" />
                  Try Again
                </Button>
              </CardContent>
            </Card>
          )}
        </div>

        {/* Info Section */}
        <div className="mt-8 space-y-6">
          <Card className="bg-transparent border-border/50 shadow-none">
            <CardContent className="p-6">
              <h3 className="text-lg font-semibold text-white mb-4">How it works</h3>
              <ul className="space-y-3 text-sm text-muted-foreground">
                <li className="flex items-start">
                  <span className="text-primary mr-3 mt-1">01</span>
                  <span><strong>Unpacking:</strong> We decompile your APK to access the raw DEX (Dalvik Executable) files.</span>
                </li>
                <li className="flex items-start">
                  <span className="text-primary mr-3 mt-1">02</span>
                  <span><strong>Encryption:</strong> Your original DEX files are encrypted using strong AES-256 and stored as raw assets.</span>
                </li>
                <li className="flex items-start">
                  <span className="text-primary mr-3 mt-1">03</span>
                  <span><strong>Injection:</strong> A native loader stub is injected. This stub decrypts your code in-memory at runtime, defeating static analysis tools.</span>
                </li>
                <li className="flex items-start">
                  <span className="text-primary mr-3 mt-1">04</span>
                  <span><strong>Repackaging:</strong> The app is rebuilt and signed with a fresh debug certificate so it's ready to install.</span>
                </li>
              </ul>
            </CardContent>
          </Card>

          <Alert className="bg-amber-500/10 border-amber-500/20 text-amber-200">
            <AlertTriangle className="h-4 w-4 text-amber-500" />
            <AlertTitle>Important Caveat</AlertTitle>
            <AlertDescription className="text-amber-200/80 mt-1">
              The protected APK uses a native loader that executes your application dynamically. Always test the resulting APK on a real device or emulator. Apps with complex native libraries (.so files) or unusual Application class setups may require manual adjustments.
            </AlertDescription>
          </Alert>
        </div>

      </div>
    </div>
  );
}
