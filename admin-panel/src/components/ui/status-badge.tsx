import {
  AlertTriangle,
  CheckCircle2,
  CircleDot,
  Info,
  XCircle,
  type LucideIcon,
} from 'lucide-react';
import { cn } from '@/lib/cn';
import type { StatusVariant } from '@/components/ui/status-helpers';

const VARIANT_CLASSES: Record<StatusVariant, string> = {
  success:
    'bg-status-success-bg text-status-success-fg border-status-success-border',
  warning:
    'bg-status-warning-bg text-status-warning-fg border-status-warning-border',
  danger:
    'bg-status-danger-bg text-status-danger-fg border-status-danger-border',
  info: 'bg-status-info-bg text-status-info-fg border-status-info-border',
  neutral:
    'bg-status-neutral-bg text-status-neutral-fg border-status-neutral-border',
};

const VARIANT_ICONS: Record<StatusVariant, LucideIcon> = {
  success: CheckCircle2,
  warning: AlertTriangle,
  danger: XCircle,
  info: Info,
  neutral: CircleDot,
};

export interface StatusBadgeProps {
  variant: StatusVariant;
  label: string;
  icon?: LucideIcon;
  live?: boolean;
  pulse?: boolean;
  className?: string;
}

export function StatusBadge({
  variant,
  label,
  icon,
  live = false,
  pulse = false,
  className,
}: StatusBadgeProps) {
  const Icon = icon ?? VARIANT_ICONS[variant];

  return (
    <span
      role={live ? 'status' : undefined}
      aria-live={live ? 'polite' : undefined}
      className={cn(
        'inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-full border px-2.5 py-0.5 text-[11px] font-medium leading-4 tracking-wide',
        VARIANT_CLASSES[variant],
        className,
      )}
    >
      {pulse ? (
        <span
          aria-hidden="true"
          className="h-1.5 w-1.5 rounded-full bg-current motion-safe:animate-pulse"
        />
      ) : (
        <Icon className="h-3 w-3 shrink-0" aria-hidden="true" />
      )}
      <span>{label}</span>
    </span>
  );
}
