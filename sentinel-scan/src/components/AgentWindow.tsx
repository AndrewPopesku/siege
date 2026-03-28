import { useEffect, useState, useRef } from "react";
import { motion } from "framer-motion";
import { Bot, CheckCircle2, AlertTriangle, Loader2 } from "lucide-react";

export type AgentStatus = "pending" | "running" | "completed";

export interface AgentData {
  id: string;
  name: string;
  icon: string;
  status: AgentStatus;
  progress: number;
  logs: string[];
  foundVulnerability: boolean;
}

interface AgentWindowProps {
  agent: AgentData;
  index: number;
}

const statusColors: Record<AgentStatus, string> = {
  pending: "bg-muted-foreground",
  running: "bg-primary",
  completed: "bg-success",
};

const AgentWindow = ({ agent, index }: AgentWindowProps) => {
  const [displayedLogs, setDisplayedLogs] = useState<string[]>([]);
  const logRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    setDisplayedLogs(agent.logs);
  }, [agent.logs]);

  useEffect(() => {
    if (logRef.current) {
      logRef.current.scrollTop = logRef.current.scrollHeight;
    }
  }, [displayedLogs]);

  const isRunning = agent.status === "running";
  const isCompleted = agent.status === "completed";

  return (
    <motion.div
      initial={{ opacity: 0, y: 20 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ delay: index * 0.1, duration: 0.4 }}
      className={`glass-card overflow-hidden flex flex-col ${
        agent.foundVulnerability && isCompleted ? "danger-glow" : ""
      }`}
    >
      {/* Progress bar */}
      <div className="h-1 bg-muted w-full">
        <motion.div
          className={`h-full ${agent.foundVulnerability && isCompleted ? "bg-destructive" : "bg-primary"}`}
          initial={{ width: "0%" }}
          animate={{ width: `${agent.progress}%` }}
          transition={{ duration: 0.3 }}
        />
      </div>

      {/* Header */}
      <div className="flex items-center justify-between px-4 py-3 border-b border-border">
        <div className="flex items-center gap-2">
          <span className="text-lg">{agent.icon}</span>
          <span className="font-semibold text-sm text-foreground">{agent.name}</span>
        </div>
        <div className="flex items-center gap-2">
          {/* Pulsing status light */}
          <div className="relative">
            <div className={`w-2.5 h-2.5 rounded-full ${statusColors[agent.status]}`} />
            {isRunning && (
              <div className="absolute inset-0 w-2.5 h-2.5 rounded-full bg-primary animate-ping opacity-75" />
            )}
          </div>
          <span className="text-xs font-mono text-muted-foreground uppercase">
            {agent.status}
          </span>
        </div>
      </div>

      {/* Terminal body */}
      <div
        ref={logRef}
        className="flex-1 min-h-[140px] max-h-[180px] overflow-y-auto px-4 py-3 space-y-1 terminal-text"
      >
        {agent.status === "pending" && (
          <div className="flex items-center gap-2 text-muted-foreground">
            <Bot className="w-4 h-4" />
            <span>Awaiting deployment...</span>
          </div>
        )}
        {displayedLogs.map((log, i) => (
          <div key={i} className="flex gap-2">
            <span className="text-muted-foreground select-none shrink-0">›</span>
            <span className={`${log.includes("⚠") || log.includes("VULN") ? "text-destructive" : log.includes("✓") ? "text-success" : "text-secondary-foreground"}`}>
              {log}
            </span>
          </div>
        ))}
        {isRunning && (
          <div className="flex items-center gap-2 text-primary">
            <Loader2 className="w-3 h-3 animate-spin" />
            <span className="animate-pulse">Processing...</span>
          </div>
        )}
        {isCompleted && (
          <div className="flex items-center gap-2 mt-1">
            {agent.foundVulnerability ? (
              <>
                <AlertTriangle className="w-3.5 h-3.5 text-destructive" />
                <span className="text-destructive font-medium">Vulnerabilities detected</span>
              </>
            ) : (
              <>
                <CheckCircle2 className="w-3.5 h-3.5 text-success" />
                <span className="text-success font-medium">No issues found</span>
              </>
            )}
          </div>
        )}
      </div>
    </motion.div>
  );
};

export default AgentWindow;
