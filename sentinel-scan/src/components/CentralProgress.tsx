import { motion } from "framer-motion";

interface CentralProgressProps {
  progress: number;
  completedAgents: number;
  totalAgents: number;
}

const CentralProgress = ({ progress, completedAgents, totalAgents }: CentralProgressProps) => {
  const radius = 54;
  const circumference = 2 * Math.PI * radius;
  const strokeDashoffset = circumference - (progress / 100) * circumference;

  return (
    <motion.div
      initial={{ opacity: 0, scale: 0.8 }}
      animate={{ opacity: 1, scale: 1 }}
      className="flex flex-col items-center gap-3"
    >
      <div className="relative w-36 h-36">
        <svg className="w-full h-full -rotate-90" viewBox="0 0 120 120">
          <circle
            cx="60" cy="60" r={radius}
            fill="none"
            stroke="hsl(var(--muted))"
            strokeWidth="6"
          />
          <motion.circle
            cx="60" cy="60" r={radius}
            fill="none"
            stroke="hsl(var(--primary))"
            strokeWidth="6"
            strokeLinecap="round"
            strokeDasharray={circumference}
            initial={{ strokeDashoffset: circumference }}
            animate={{ strokeDashoffset }}
            transition={{ duration: 0.5 }}
            style={{ filter: "drop-shadow(0 0 8px hsl(var(--primary) / 0.4))" }}
          />
        </svg>
        <div className="absolute inset-0 flex flex-col items-center justify-center">
          <span className="text-3xl font-bold text-foreground font-mono">{Math.round(progress)}%</span>
          <span className="text-xs text-muted-foreground font-mono">{completedAgents}/{totalAgents} agents</span>
        </div>
      </div>
      <span className="text-sm text-muted-foreground font-mono">Aggregate Scan Progress</span>
    </motion.div>
  );
};

export default CentralProgress;
