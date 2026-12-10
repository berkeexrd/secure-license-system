import { cn } from '@/lib/cn';

export function BorderBeam({ className }: { className?: string }) {
  return <div aria-hidden="true" className={cn('sls-border-beam', className)} />;
}
