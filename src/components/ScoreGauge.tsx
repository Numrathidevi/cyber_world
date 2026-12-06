import type { RiskLevel } from '../types.ts';

interface ScoreGaugeProps {
  score: number;
  confidencePct: number;
  riskLevel: RiskLevel;
}

const STROKE_COLOR: Record<RiskLevel, string> = {
  Low: '#10b981',
  Medium: '#f59e0b',
  High: '#f97316',
  Critical: '#ef4444',
};

export function ScoreGauge({ score, confidencePct, riskLevel }: ScoreGaugeProps) {
  const clamped = Math.max(0, Math.min(100, Math.round(score)));
  const radius = 42;
  const circumference = 2 * Math.PI * radius;
  const strokeDashoffset = circumference - (clamped / 100) * circumference;

  return (
    <div
      role="img"
      aria-label={`Risk score ${clamped} of 100, ${confidencePct}% sure`}
      className="flex flex-col items-center justify-center shrink-0"
    >
      <div className="relative h-28 w-28 flex items-center justify-center">
        <svg className="h-28 w-28 -rotate-90" viewBox="0 0 100 100" aria-hidden="true">
          <circle
            cx="50"
            cy="50"
            r={radius}
            fill="none"
            stroke="currentColor"
            strokeOpacity="0.16"
            strokeWidth="10"
          />
          <circle
            cx="50"
            cy="50"
            r={radius}
            fill="none"
            stroke={STROKE_COLOR[riskLevel]}
            strokeWidth="10"
            strokeLinecap="round"
            strokeDasharray={circumference}
            strokeDashoffset={strokeDashoffset}
            className="transition-[stroke-dashoffset] duration-700 ease-out"
          />
        </svg>
        <div className="absolute inset-0 flex flex-col items-center justify-center text-center">
          <span className="text-xl font-extrabold leading-none tabular-nums">
            {clamped}
          </span>
          <span className="mt-1 text-[11px] font-semibold opacity-85">of 100</span>
        </div>
      </div>
      <span className="mt-1.5 text-xs font-semibold tabular-nums">
        {confidencePct}% sure
      </span>
    </div>
  );
}
