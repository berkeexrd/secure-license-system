import { useState, type ReactNode } from 'react';
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { BarChart3, Table2 } from 'lucide-react';
import { SpotlightCard } from '@/components/21st/spotlight-card';
import { Button } from '@/components/ui/button';
import { useI18n } from '@/i18n';
import { formatNumber } from '@/lib/format';
import { cn } from '@/lib/cn';

export interface ChartSeriesPoint {
  bucket: string;
  total: number;
  success?: number;
  failed?: number;
}

export interface ChartCardProps {
  title: string;
  subtitle?: string;
  data: ChartSeriesPoint[];
  chartStyle?: 'area' | 'bar';
  loading?: boolean;
  headerControls?: ReactNode;
  className?: string;
}

export function ChartCard({
  title,
  subtitle,
  data,
  chartStyle = 'area',
  loading = false,
  headerControls,
  className,
}: ChartCardProps) {
  const { t, locale } = useI18n();
  const [tableMode, setTableMode] = useState(false);

  const hasSuccessSplit = data.some(
    (d) => typeof d.success === 'number' || typeof d.failed === 'number',
  );

  return (
    <SpotlightCard className={cn('p-4 sm:p-5', className)}>
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div className="min-w-0">
          <h3 className="truncate text-sm font-semibold tracking-tight text-foreground">{title}</h3>
          {subtitle ? (
            <p className="mt-0.5 text-xs text-muted-foreground">{subtitle}</p>
          ) : null}
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {headerControls}
          <Button
            type="button"
            variant="outline"
            size="sm"
            aria-pressed={tableMode}
            onClick={() => setTableMode((prev) => !prev)}
          >
            {tableMode ? (
              <>
                <BarChart3 className="h-3.5 w-3.5" aria-hidden="true" />
                <span>{t('common.viewAsChart')}</span>
              </>
            ) : (
              <>
                <Table2 className="h-3.5 w-3.5" aria-hidden="true" />
                <span>{t('common.viewAsTable')}</span>
              </>
            )}
          </Button>
        </div>
      </div>

      <div className="mt-4 min-w-0">
        {loading ? (
          <div className="flex h-[240px] items-center justify-center rounded-md border border-dashed border-border text-xs text-muted-foreground">
            {t('common.loading')}
          </div>
        ) : data.length === 0 ? (
          <div className="flex h-[240px] items-center justify-center rounded-md border border-dashed border-border text-xs text-muted-foreground">
            {t('common.noData')}
          </div>
        ) : tableMode ? (
          <div className="w-full overflow-x-auto rounded-md border border-border">
            <table className="w-full min-w-[420px] border-collapse text-left text-xs">
              <thead>
                <tr className="border-b border-border bg-muted/60 text-muted-foreground">
                  <th scope="col" className="px-3 py-2 font-medium">
                    {t('overview.charts.bucket')}
                  </th>
                  <th scope="col" className="px-3 py-2 text-right font-medium">
                    {t('overview.charts.total')}
                  </th>
                  {hasSuccessSplit ? (
                    <>
                      <th scope="col" className="px-3 py-2 text-right font-medium">
                        {t('overview.charts.success')}
                      </th>
                      <th scope="col" className="px-3 py-2 text-right font-medium">
                        {t('overview.charts.failed')}
                      </th>
                    </>
                  ) : null}
                </tr>
              </thead>
              <tbody>
                {data.map((row) => (
                  <tr
                    key={row.bucket}
                    className="border-b border-border last:border-b-0 hover:bg-accent/40"
                  >
                    <td className="px-3 py-2 font-mono text-foreground">{row.bucket}</td>
                    <td className="px-3 py-2 text-right font-mono tabular-nums text-foreground">
                      {formatNumber(row.total, locale)}
                    </td>
                    {hasSuccessSplit ? (
                      <>
                        <td className="px-3 py-2 text-right font-mono tabular-nums text-status-success-fg">
                          {formatNumber(row.success ?? 0, locale)}
                        </td>
                        <td className="px-3 py-2 text-right font-mono tabular-nums text-status-danger-fg">
                          {formatNumber(row.failed ?? 0, locale)}
                        </td>
                      </>
                    ) : null}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <div className="h-[240px] w-full min-w-0">
            <ResponsiveContainer width="100%" height={240} minWidth={120}>
              {chartStyle === 'bar' ? (
                <BarChart data={data} margin={{ top: 8, right: 8, left: -16, bottom: 0 }}>
                  <CartesianGrid stroke="var(--chart-grid)" strokeDasharray="3 3" vertical={false} />
                  <XAxis
                    dataKey="bucket"
                    tick={{ fill: 'var(--subtle-foreground)', fontSize: 11 }}
                    axisLine={{ stroke: 'var(--border)' }}
                    tickLine={false}
                    minTickGap={24}
                  />
                  <YAxis
                    tick={{ fill: 'var(--subtle-foreground)', fontSize: 11 }}
                    axisLine={false}
                    tickLine={false}
                    allowDecimals={false}
                  />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: 'var(--popover)',
                      borderColor: 'var(--border-strong)',
                      borderRadius: '8px',
                      color: 'var(--popover-foreground)',
                      fontSize: '12px',
                    }}
                  />
                  {hasSuccessSplit ? (
                    <>
                      <Bar dataKey="success" name={t('overview.charts.success')} fill="var(--chart-2)" radius={[3, 3, 0, 0]} />
                      <Bar dataKey="failed" name={t('overview.charts.failed')} fill="var(--chart-5)" radius={[3, 3, 0, 0]} />
                    </>
                  ) : (
                    <Bar dataKey="total" name={t('overview.charts.total')} fill="var(--chart-1)" radius={[3, 3, 0, 0]} />
                  )}
                </BarChart>
              ) : (
                <AreaChart data={data} margin={{ top: 8, right: 8, left: -16, bottom: 0 }}>
                  <CartesianGrid stroke="var(--chart-grid)" strokeDasharray="3 3" vertical={false} />
                  <XAxis
                    dataKey="bucket"
                    tick={{ fill: 'var(--subtle-foreground)', fontSize: 11 }}
                    axisLine={{ stroke: 'var(--border)' }}
                    tickLine={false}
                    minTickGap={24}
                  />
                  <YAxis
                    tick={{ fill: 'var(--subtle-foreground)', fontSize: 11 }}
                    axisLine={false}
                    tickLine={false}
                    allowDecimals={false}
                  />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: 'var(--popover)',
                      borderColor: 'var(--border-strong)',
                      borderRadius: '8px',
                      color: 'var(--popover-foreground)',
                      fontSize: '12px',
                    }}
                  />
                  {hasSuccessSplit ? (
                    <>
                      <Area
                        type="monotone"
                        dataKey="success"
                        name={t('overview.charts.success')}
                        stroke="var(--chart-2)"
                        fill="var(--chart-2)"
                        fillOpacity={0.14}
                        strokeWidth={1.75}
                      />
                      <Area
                        type="monotone"
                        dataKey="failed"
                        name={t('overview.charts.failed')}
                        stroke="var(--chart-5)"
                        fill="var(--chart-5)"
                        fillOpacity={0.14}
                        strokeWidth={1.75}
                      />
                    </>
                  ) : (
                    <Area
                      type="monotone"
                      dataKey="total"
                      name={t('overview.charts.total')}
                      stroke="var(--chart-1)"
                      fill="var(--chart-1)"
                      fillOpacity={0.14}
                      strokeWidth={1.75}
                    />
                  )}
                </AreaChart>
              )}
            </ResponsiveContainer>
          </div>
        )}
      </div>
    </SpotlightCard>
  );
}
