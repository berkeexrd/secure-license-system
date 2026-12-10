import { useState } from 'react';
import { Check, Copy } from 'lucide-react';
import { toast } from 'sonner';
import { cn } from '@/lib/cn';
import { copyTextToClipboard } from '@/lib/format';
import { useI18n } from '@/i18n';

export interface CopyButtonProps {
  value: string;
  label?: string;
  className?: string;
  size?: 'sm' | 'xs';
}

export function CopyButton({ value, label, className, size = 'xs' }: CopyButtonProps) {
  const { t } = useI18n();
  const [copied, setCopied] = useState(false);

  const handleCopy = async () => {
    const ok = await copyTextToClipboard(value);
    if (ok) {
      setCopied(true);
      toast.success(t('common.copied'));
      window.setTimeout(() => setCopied(false), 1800);
    }
  };

  return (
    <button
      type="button"
      onClick={() => void handleCopy()}
      aria-label={label ? `${t('common.copy')} ${label}` : t('common.copy')}
      title={t('common.copy')}
      className={cn(
        'inline-flex shrink-0 items-center gap-1 rounded border border-border bg-secondary text-muted-foreground transition-colors hover:border-border-strong hover:text-foreground',
        size === 'xs' ? 'h-6 px-1.5 text-[11px]' : 'h-8 px-2.5 text-xs',
        className,
      )}
    >
      {copied ? (
        <Check className="h-3 w-3 text-status-success-fg" aria-hidden="true" />
      ) : (
        <Copy className="h-3 w-3" aria-hidden="true" />
      )}
      {label ? <span>{label}</span> : null}
    </button>
  );
}
