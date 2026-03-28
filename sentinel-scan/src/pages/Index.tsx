import { useState, useCallback } from "react";
import { AnimatePresence } from "framer-motion";
import HeroSection from "@/components/HeroSection";
import ScanningDashboard from "@/components/ScanningDashboard";
import VulnerabilityReport from "@/components/VulnerabilityReport";
import { StructuredReport } from "@/lib/api";

type Phase = "input" | "scanning" | "results";

const Index = () => {
  const [phase, setPhase] = useState<Phase>("input");
  const [targetUrl, setTargetUrl] = useState("");
  const [report, setReport] = useState("");
  const [structured, setStructured] = useState<StructuredReport | undefined>(undefined);

  const handleStartScan = useCallback((url: string) => {
    setTargetUrl(url);
    setPhase("scanning");
  }, []);

  const handleScanComplete = useCallback((reportContent: string, structuredData?: StructuredReport) => {
    setReport(reportContent);
    setStructured(structuredData);
    setPhase("results");
  }, []);

  const handleReset = useCallback(() => {
    setPhase("input");
    setTargetUrl("");
    setReport("");
    setStructured(undefined);
  }, []);

  return (
    <div className="min-h-screen bg-background">
      <AnimatePresence mode="wait">
        {phase === "input" && (
          <HeroSection key="hero" onStartScan={handleStartScan} />
        )}
        {phase === "scanning" && (
          <ScanningDashboard key="scanning" url={targetUrl} onComplete={handleScanComplete} />
        )}
        {phase === "results" && (
          <VulnerabilityReport key="results" report={report} structured={structured} onReset={handleReset} />
        )}
      </AnimatePresence>
    </div>
  );
};

export default Index;
