const API_URL = import.meta.env.VITE_API_URL || "";

export interface StructuredFinding {
  title: string;
  severity: string;
  vuln_type: string;
  description: string;
  evidence: string;
  remediation: string;
  endpoint: string;
  parameter: string;
  payload: string;
  agent_id: string;
  cwe: { id: string; name: string };
  mitre: { id: string; name: string } | null;
  cvss: { score: number; vector: string };
}

export interface StructuredReport {
  target_url: string;
  score: number;
  severity_counts: Record<string, number>;
  findings: StructuredFinding[];
  rejected_findings: StructuredFinding[];
  total_tested: number;
  total_validated: number;
  total_rejected: number;
}

export interface ScanEvent {
  type:
    | "agent_start"
    | "agent_complete"
    | "log"
    | "phase_start"
    | "phase_complete"
    | "final_report"
    | "scan_complete"
    | "error";
  agent_id?: string;
  name?: string;
  message?: string;
  content?: string;
  found_vulnerability?: boolean;
  phase?: string;
  findings_count?: number;
  validated_count?: number;
  rejected_count?: number;
  structured?: StructuredReport;
}

export function startScan(
  url: string,
  onEvent: (event: ScanEvent) => void,
  onDone: () => void,
  onError: (error: string) => void,
): () => void {
  const abortController = new AbortController();

  (async () => {
    try {
      const response = await fetch(`${API_URL}/api/scan`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url }),
        signal: abortController.signal,
      });

      if (!response.ok) {
        onError(`Server error: ${response.status}`);
        return;
      }

      const reader = response.body?.getReader();
      if (!reader) {
        onError("No response body");
        return;
      }

      const decoder = new TextDecoder();
      let buffer = "";

      while (true) {
        const { done, value } = await reader.read();
        if (done) break;

        buffer += decoder.decode(value, { stream: true });
        const lines = buffer.split("\n");
        buffer = lines.pop() || "";

        for (const line of lines) {
          const trimmed = line.trim();
          if (trimmed.startsWith("data:")) {
            const jsonStr = trimmed.slice(5).trim();
            if (jsonStr) {
              try {
                const event: ScanEvent = JSON.parse(jsonStr);
                onEvent(event);
                if (event.type === "scan_complete") {
                  onDone();
                  return;
                }
              } catch {
                // skip malformed events
              }
            }
          }
        }
      }

      onDone();
    } catch (err: unknown) {
      if (err instanceof Error && err.name === "AbortError") return;
      onError(err instanceof Error ? err.message : "Unknown error");
    }
  })();

  return () => abortController.abort();
}
