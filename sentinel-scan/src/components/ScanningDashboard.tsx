import { useEffect, useState, useCallback, useRef } from "react";
import { motion } from "framer-motion";
import AgentWindow, { AgentData } from "./AgentWindow";
import CentralProgress from "./CentralProgress";
import { startScan, ScanEvent, StructuredReport } from "@/lib/api";

const AGENT_TEMPLATES: Omit<AgentData, "status" | "progress" | "logs" | "foundVulnerability">[] = [
  // Phase 1: Recon
  { id: "recon", name: "Recon Scanner", icon: "🕵️" },
  // Phase 2: Attack executors
  { id: "sqli", name: "SQL Injection", icon: "💉" },
  { id: "xss", name: "XSS Scanner", icon: "🛡️" },
  { id: "auth", name: "Auth Auditor", icon: "🔑" },
  { id: "ssrf", name: "SSRF Detector", icon: "🌐" },
  { id: "cmdi", name: "Command Injection", icon: "⚡" },
  { id: "csrf", name: "CSRF Tester", icon: "🔄" },
  { id: "path_traversal", name: "Path Traversal", icon: "📁" },
];

const PHASE_LABELS: Record<string, string> = {
  recon: "Phase 1 — Reconnaissance",
  attack: "Phase 2 — Attack Execution",
  validation: "Phase 3 — Finding Validation",
  reporting: "Phase 4 — Report Generation",
};

interface ScanningDashboardProps {
  url: string;
  onComplete: (report: string, structured?: StructuredReport) => void;
}

const ScanningDashboard = ({ url, onComplete }: ScanningDashboardProps) => {
  const [agents, setAgents] = useState<AgentData[]>(
    AGENT_TEMPLATES.map((t) => ({
      ...t,
      status: "pending",
      progress: 0,
      logs: [],
      foundVulnerability: false,
    }))
  );
  const [currentPhase, setCurrentPhase] = useState("recon");
  const [phaseMessage, setPhaseMessage] = useState("");
  const reportRef = useRef("");
  const structuredRef = useRef<StructuredReport | undefined>(undefined);
  const cancelRef = useRef<(() => void) | null>(null);

  const handleEvent = useCallback((event: ScanEvent) => {
    switch (event.type) {
      case "phase_start":
        if (event.phase) setCurrentPhase(event.phase);
        if (event.message) setPhaseMessage(event.message);
        break;

      case "phase_complete":
        if (event.phase) {
          setPhaseMessage(
            event.validated_count !== undefined
              ? `Validated ${event.validated_count} findings (${event.rejected_count || 0} rejected)`
              : `Found ${event.findings_count || 0} findings`
          );
        }
        break;

      case "agent_start":
        setAgents((prev) =>
          prev.map((a) =>
            a.id === event.agent_id ? { ...a, status: "running" } : a
          )
        );
        break;

      case "log":
        setAgents((prev) =>
          prev.map((a) => {
            if (a.id !== event.agent_id) return a;
            const newLogs = [...a.logs, event.message || ""];
            const progress = Math.min(newLogs.length * 5, 90);
            return { ...a, logs: newLogs, progress, status: "running" as const };
          })
        );
        break;

      case "agent_complete":
        setAgents((prev) =>
          prev.map((a) =>
            a.id === event.agent_id
              ? {
                  ...a,
                  status: "completed",
                  progress: 100,
                  foundVulnerability: event.found_vulnerability || false,
                }
              : a
          )
        );
        break;

      case "final_report":
        reportRef.current = event.content || "";
        structuredRef.current = event.structured;
        break;

      case "error":
        console.error("Scan error:", event.message);
        break;
    }
  }, []);

  useEffect(() => {
    const cancel = startScan(
      url,
      handleEvent,
      () => {
        setTimeout(() => onComplete(reportRef.current, structuredRef.current), 1500);
      },
      (error) => {
        console.error("Scan failed:", error);
        setTimeout(() => onComplete(reportRef.current || `Scan error: ${error}`, structuredRef.current), 2000);
      }
    );
    cancelRef.current = cancel;
    return () => cancel();
  }, [url, handleEvent, onComplete]);

  const completedCount = agents.filter((a) => a.status === "completed").length;
  const allAgentsDone = completedCount === agents.length;
  const isPostProcessing = allAgentsDone && (currentPhase === "validation" || currentPhase === "reporting");
  const overallProgress =
    agents.reduce((sum, a) => sum + a.progress, 0) / agents.length;

  return (
    <motion.div
      initial={{ opacity: 0 }}
      animate={{ opacity: 1 }}
      exit={{ opacity: 0 }}
      className="min-h-screen px-6 py-8 max-w-7xl mx-auto"
    >
      {/* Header */}
      <div className="text-center mb-8">
        <p className="text-sm font-mono text-muted-foreground mb-1">Scanning target</p>
        <h2 className="text-xl font-bold text-primary font-mono">{url}</h2>
        <div className="mt-3 flex items-center justify-center gap-2">
          <span className="inline-block w-2 h-2 rounded-full bg-primary animate-pulse" />
          <span className="text-xs font-mono text-muted-foreground">
            {PHASE_LABELS[currentPhase] || currentPhase}
          </span>
        </div>
        {phaseMessage && (
          <p className="text-xs text-muted-foreground mt-1 font-mono">{phaseMessage}</p>
        )}
      </div>

      {/* Post-processing overlay when agents are done but report is generating */}
      {isPostProcessing && (
        <motion.div
          initial={{ opacity: 0, y: 10 }}
          animate={{ opacity: 1, y: 0 }}
          className="glass-card p-6 mb-8 text-center border border-primary/30"
        >
          <div className="flex items-center justify-center gap-3 mb-3">
            <svg className="animate-spin h-5 w-5 text-primary" viewBox="0 0 24 24" fill="none">
              <circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="4" />
              <path className="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4z" />
            </svg>
            <span className="text-sm font-semibold text-foreground">
              {currentPhase === "validation" ? "Validating Findings..." : "Generating Report..."}
            </span>
          </div>
          <p className="text-xs text-muted-foreground font-mono">
            {currentPhase === "validation"
              ? "Cross-checking findings against evidence for false positives"
              : "Compiling validated findings with CVSS scores and remediation guidance"}
          </p>
          <div className="mt-4 w-full bg-muted rounded-full h-1.5 overflow-hidden">
            <motion.div
              className="h-full bg-primary rounded-full"
              initial={{ width: "0%" }}
              animate={{ width: "100%" }}
              transition={{ duration: currentPhase === "validation" ? 15 : 20, ease: "linear" }}
            />
          </div>
        </motion.div>
      )}

      {/* Central Progress */}
      {!isPostProcessing && (
        <div className="flex justify-center mb-10">
          <CentralProgress
            progress={overallProgress}
            completedAgents={completedCount}
            totalAgents={agents.length}
          />
        </div>
      )}

      {/* Agent Grid */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
        {agents.map((agent, i) => (
          <AgentWindow key={agent.id} agent={agent} index={i} />
        ))}
      </div>
    </motion.div>
  );
};

export default ScanningDashboard;
