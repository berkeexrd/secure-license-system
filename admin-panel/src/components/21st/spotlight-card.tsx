import { useRef, type HTMLAttributes, type PointerEvent } from 'react';
import { cn } from '@/lib/cn';

export interface SpotlightCardProps extends HTMLAttributes<HTMLDivElement> {
  interactive?: boolean;
}

export function SpotlightCard({
  className,
  children,
  interactive = true,
  onPointerMove,
  ...props
}: SpotlightCardProps) {
  const cardRef = useRef<HTMLDivElement | null>(null);

  const handlePointerMove = (e: PointerEvent<HTMLDivElement>) => {
    onPointerMove?.(e);
    if (!interactive || !cardRef.current) return;
    if (
      typeof window !== 'undefined' &&
      window.matchMedia?.('(prefers-reduced-motion: reduce)').matches
    ) {
      return;
    }
    const rect = cardRef.current.getBoundingClientRect();
    const x = e.clientX - rect.left;
    const y = e.clientY - rect.top;
    cardRef.current.style.setProperty('--spotlight-x', `${x}px`);
    cardRef.current.style.setProperty('--spotlight-y', `${y}px`);
  };

  return (
    <div
      ref={cardRef}
      onPointerMove={handlePointerMove}
      className={cn(
        'group relative min-w-0 overflow-hidden rounded-lg border border-border bg-card text-card-foreground transition-colors hover:border-border-strong',
        className,
      )}
      {...props}
    >
      {interactive ? (
        <div
          aria-hidden="true"
          className="sls-spotlight-overlay pointer-events-none absolute inset-0 opacity-0 transition-opacity duration-300 group-hover:opacity-100"
          style={{
            background:
              'radial-gradient(480px circle at var(--spotlight-x, 50%) var(--spotlight-y, 50%), var(--spotlight-color), transparent 45%)',
          }}
        />
      ) : null}
      <div className="relative z-10 min-w-0">{children}</div>
    </div>
  );
}
