import { cn } from '@/lib/cn';

export interface SparklineProps {
  values: number[];
  variant?: 'area' | 'bars';
  className?: string;
  strokeColor?: string;
}

export function Sparkline({
  values,
  variant = 'area',
  className,
  strokeColor = 'var(--chart-1)',
}: SparklineProps) {
  const safeValues = values.length >= 2 ? values : values.length === 1 ? [values[0] ?? 0, values[0] ?? 0] : [0, 0];
  const width = 120;
  const height = 32;
  const padY = 3;
  const min = Math.min(...safeValues);
  const max = Math.max(...safeValues);
  const span = max - min;

  if (variant === 'bars') {
    const barGap = 2;
    const barWidth = Math.max(2, (width - barGap * (safeValues.length - 1)) / safeValues.length);
    return (
      <svg
        viewBox={`0 0 ${width} ${height}`}
        preserveAspectRatio="none"
        aria-hidden="true"
        className={cn('h-8 w-full', className)}
      >
        {safeValues.map((val, idx) => {
          const norm = span === 0 ? (val > 0 ? 0.5 : 0.1) : (val - min) / span;
          const h = Math.max(2, norm * (height - padY * 2));
          const x = idx * (barWidth + barGap);
          const y = height - h;
          return (
            <rect
              key={idx}
              x={x}
              y={y}
              width={barWidth}
              height={h}
              rx={1}
              fill={strokeColor}
              fillOpacity={0.65}
            />
          );
        })}
      </svg>
    );
  }

  const points = safeValues.map((val, idx) => {
    const x = (idx / Math.max(1, safeValues.length - 1)) * width;
    const norm = span === 0 ? 0.5 : (val - min) / span;
    const y = height - padY - norm * (height - padY * 2);
    return `${x.toFixed(1)},${y.toFixed(1)}`;
  });

  const linePath = `M ${points.join(' L ')}`;
  const areaPath = `${linePath} L ${width},${height} L 0,${height} Z`;

  return (
    <svg
      viewBox={`0 0 ${width} ${height}`}
      preserveAspectRatio="none"
      aria-hidden="true"
      className={cn('h-8 w-full', className)}
    >
      <path d={areaPath} fill={strokeColor} fillOpacity={0.12} />
      <path d={linePath} fill="none" stroke={strokeColor} strokeWidth={1.6} strokeLinejoin="round" />
    </svg>
  );
}
