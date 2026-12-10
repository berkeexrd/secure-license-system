import * as DialogPrimitive from '@radix-ui/react-dialog';
import { X } from 'lucide-react';
import type { ReactNode } from 'react';
import { cn } from '@/lib/cn';
import { CopyButton } from '@/components/ui/copy-button';
import { useI18n } from '@/i18n';

export interface SlideOverDrawerProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  title: string;
  subtitle?: string;
  copyId?: string;
  children: ReactNode;
  footer?: ReactNode;
  className?: string;
}

export function SlideOverDrawer({
  open,
  onOpenChange,
  title,
  subtitle,
  copyId,
  children,
  footer,
  className,
}: SlideOverDrawerProps) {
  const { t } = useI18n();
  return (
    <DialogPrimitive.Root open={open} onOpenChange={onOpenChange}>
      <DialogPrimitive.Portal>
        <DialogPrimitive.Overlay className="fixed inset-0 z-50 bg-black/65 backdrop-blur-xs" />
        <DialogPrimitive.Content
          className={cn(
            'fixed inset-y-0 right-0 z-50 flex h-[100dvh] w-full max-w-full flex-col border-l border-border-strong bg-popover text-popover-foreground shadow-2xl focus:outline-none sm:max-w-[540px] lg:max-w-[620px]',
            className,
          )}
        >
          <div className="flex shrink-0 items-start justify-between gap-3 border-b border-border px-5 py-4">
            <div className="min-w-0 flex-1">
              <div className="flex items-center gap-2">
                <DialogPrimitive.Title className="truncate text-base font-semibold tracking-tight text-foreground">
                  {title}
                </DialogPrimitive.Title>
                {copyId ? <CopyButton value={copyId} /> : null}
              </div>
              {subtitle ? (
                <DialogPrimitive.Description className="mt-0.5 truncate font-mono text-xs text-muted-foreground">
                  {subtitle}
                </DialogPrimitive.Description>
              ) : (
                <DialogPrimitive.Description className="sr-only">
                  {title}
                </DialogPrimitive.Description>
              )}
            </div>
            <DialogPrimitive.Close asChild>
              <button
                type="button"
                aria-label={t('common.closeDrawer')}
                title={t('common.closeDrawer')}
                className="rounded-md p-1.5 text-muted-foreground transition-colors hover:bg-accent hover:text-foreground"
              >
                <X className="h-4 w-4" aria-hidden="true" />
              </button>
            </DialogPrimitive.Close>
          </div>

          <div className="min-h-0 flex-1 overflow-y-auto px-5 py-4">{children}</div>

          {footer ? (
            <div className="flex shrink-0 flex-wrap items-center justify-end gap-2 border-t border-border px-5 py-3">
              {footer}
            </div>
          ) : null}
        </DialogPrimitive.Content>
      </DialogPrimitive.Portal>
    </DialogPrimitive.Root>
  );
}
