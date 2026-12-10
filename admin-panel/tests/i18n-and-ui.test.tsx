import { describe, expect, it } from 'vitest';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { en } from '@/i18n/en';
import { tr } from '@/i18n/tr';
import { I18nProvider } from '@/i18n';
import { StatusBadge } from '@/components/ui/status-badge';
import { ChartCard } from '@/components/ui/chart-card';
import { getVisibleNavItems, isNavPathActive } from '@/components/layout/nav-config';
import type { ColumnDef } from '@tanstack/react-table';
import { DataTable } from '@/components/ui/data-table';
import type { StatusVariant } from '@/components/ui/status-helpers';

describe('Bilingual EN/TR i18n dictionary parity', () => {
  it('has identical keys and non-empty strings across EN and TR', () => {
    const enKeys = Object.keys(en).sort();
    const trKeys = Object.keys(tr).sort();
    expect(trKeys).toEqual(enKeys);
    for (const key of enKeys) {
      expect(en[key as keyof typeof en].trim().length).toBeGreaterThan(0);
      expect(tr[key as keyof typeof tr].trim().length).toBeGreaterThan(0);
    }
  });
});

describe('StatusBadge WCAG-AA icon + text contract', () => {
  it('renders an icon and visible text label across all 5 semantic states', () => {
    const variants: StatusVariant[] = ['success', 'warning', 'danger', 'info', 'neutral'];
    const { container } = render(
      <div>
        {variants.map((v) => (
          <StatusBadge key={v} variant={v} label={`State ${v}`} />
        ))}
      </div>,
    );

    for (const v of variants) {
      expect(screen.getByText(`State ${v}`)).toBeInTheDocument();
    }
    const svgs = container.querySelectorAll('svg[aria-hidden="true"]');
    expect(svgs.length).toBe(5);
  });
});

describe('ChartCard View as Table accessibility toggle', () => {
  it('switches cleanly from SVG chart to semantic HTML table on toggle', async () => {
    const user = userEvent.setup();
    render(
      <I18nProvider>
        <ChartCard
          title="Validations"
          data={[
            { bucket: '2026-12-08', total: 42, success: 40, failed: 2 },
            { bucket: '2026-12-09', total: 55, success: 52, failed: 3 },
          ]}
        />
      </I18nProvider>,
    );

    const toggleBtn = screen.getByRole('button', { name: /view as table/i });
    expect(toggleBtn).toHaveAttribute('aria-pressed', 'false');
    expect(screen.queryByRole('table')).not.toBeInTheDocument();

    await user.click(toggleBtn);
    expect(toggleBtn).toHaveAttribute('aria-pressed', 'true');
    const table = screen.getByRole('table');
    expect(table).toBeInTheDocument();
    expect(screen.getByText('2026-12-08')).toBeInTheDocument();
    expect(screen.getByText('55')).toBeInTheDocument();
  });
});

describe('RBAC navigation & segment-boundary route matching', () => {
  it('filters sidebar routes cleanly across all 5 staff roles to prevent spurious 403s', () => {
    const superKeys = getVisibleNavItems('super_admin').map((i) => i.key);
    const adminKeys = getVisibleNavItems('admin').map((i) => i.key);
    const auditorKeys = getVisibleNavItems('auditor').map((i) => i.key);
    const supportKeys = getVisibleNavItems('support').map((i) => i.key);
    const resellerKeys = getVisibleNavItems('reseller').map((i) => i.key);

    expect(superKeys).toHaveLength(11);
    expect(adminKeys).toHaveLength(11);
    expect(auditorKeys).toHaveLength(11);

    // Support cannot access integrations (webhooks/api-keys/signing-keys)
    expect(supportKeys).not.toContain('integrations');
    expect(supportKeys).toContain('users');
    expect(supportKeys).toContain('security');

    // Reseller cannot access users, security, or integrations
    expect(resellerKeys).not.toContain('users');
    expect(resellerKeys).not.toContain('security');
    expect(resellerKeys).not.toContain('integrations');
    expect(resellerKeys).toContain('licenses');
    expect(resellerKeys).toContain('playground');
  });

  it('matches routes strictly on segment boundaries', () => {
    expect(isNavPathActive('/', '/')).toBe(true);
    expect(isNavPathActive('/licenses', '/')).toBe(false);
    expect(isNavPathActive('/licenses', '/licenses')).toBe(true);
    expect(isNavPathActive('/licenses/123', '/licenses')).toBe(true);
    expect(isNavPathActive('/licenses-v2', '/licenses')).toBe(false);
  });
});

describe('DataTable localized Columns dropdown (M4-B08)', () => {
  it('displays localized header labels rather than raw camelCase column IDs', async () => {
    const user = userEvent.setup();
    interface Row {
      id: string;
      keyPrefix: string;
      lastHeartbeatAt: string;
    }
    const cols: ColumnDef<Row, unknown>[] = [
      { id: 'keyPrefix', header: 'Lisans Anahtarı', cell: ({ row }) => row.original.keyPrefix },
      {
        id: 'lastHeartbeatAt',
        header: 'Son Sinyal',
        cell: ({ row }) => row.original.lastHeartbeatAt,
      },
    ];
    render(
      <I18nProvider>
        <DataTable
          data={[{ id: '1', keyPrefix: 'SLS', lastHeartbeatAt: 'now' }]}
          columns={cols}
        />
      </I18nProvider>,
    );

    const colBtn = screen.getByRole('button', { name: /columns/i });
    await user.click(colBtn);
    expect(screen.getAllByText('Lisans Anahtarı').length).toBeGreaterThanOrEqual(2);
    expect(screen.getAllByText('Son Sinyal').length).toBeGreaterThanOrEqual(2);
    expect(screen.queryByText(/keyPrefix/i)).not.toBeInTheDocument();
    expect(screen.queryByText(/lastHeartbeatAt/i)).not.toBeInTheDocument();
  });
});
