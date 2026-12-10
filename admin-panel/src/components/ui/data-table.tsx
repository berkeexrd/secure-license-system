import { useMemo, useState, type ReactNode } from 'react';
import {
  flexRender,
  getCoreRowModel,
  useReactTable,
  type ColumnDef,
  type RowSelectionState,
  type VisibilityState,
} from '@tanstack/react-table';
import * as DropdownMenu from '@radix-ui/react-dropdown-menu';
import {
  ArrowDown,
  ArrowUp,
  ArrowUpDown,
  Columns3,
  Rows3,
  X,
} from 'lucide-react';
import { cn } from '@/lib/cn';
import { Button } from '@/components/ui/button';
import { Checkbox } from '@/components/ui/switch';
import {
  getStoredTableDensity,
  setStoredTableDensity,
  type TableDensity,
} from '@/lib/storage';
import { useI18n } from '@/i18n';
import type { PaginationMeta } from '@/types/api';

export interface ActiveFilterChip {
  key: string;
  label: string;
  onRemove: () => void;
}

export interface DataTableProps<TData extends { id: string }> {
  data: TData[];
  columns: ColumnDef<TData, unknown>[];
  meta?: PaginationMeta;
  loading?: boolean;
  error?: string | null;
  onRetry?: () => void;
  sortBy?: string;
  sortOrder?: 'asc' | 'desc';
  onSortChange?: (sortBy: string, order: 'asc' | 'desc') => void;
  onPageChange?: (page: number) => void;
  filterChips?: ActiveFilterChip[];
  onClearFilters?: () => void;
  selectable?: boolean;
  selectedIds?: Record<string, boolean>;
  onSelectedIdsChange?: (next: Record<string, boolean>) => void;
  bulkActions?: ReactNode;
  emptyNoData?: ReactNode;
  emptyNoMatch?: ReactNode;
  onRowClick?: (row: TData) => void;
  getRowDataAttributes?: (row: TData) => Record<string, string>;
  minTableWidthClass?: string;
}

export function DataTable<TData extends { id: string }>({
  data,
  columns,
  meta,
  loading = false,
  error = null,
  onRetry,
  sortBy,
  sortOrder = 'desc',
  onSortChange,
  onPageChange,
  filterChips = [],
  onClearFilters,
  selectable = false,
  selectedIds,
  onSelectedIdsChange,
  bulkActions,
  emptyNoData,
  emptyNoMatch,
  onRowClick,
  getRowDataAttributes,
  minTableWidthClass = 'min-w-[680px]',
}: DataTableProps<TData>) {
  const { t } = useI18n();
  const [density, setDensity] = useState<TableDensity>(() => getStoredTableDensity());
  const [columnVisibility, setColumnVisibility] = useState<VisibilityState>({});
  const [internalSelection, setInternalSelection] = useState<RowSelectionState>({});

  const rowSelection = selectedIds ?? internalSelection;

  const setRowSelection = (
    updater: RowSelectionState | ((prev: RowSelectionState) => RowSelectionState),
  ) => {
    const next = typeof updater === 'function' ? updater(rowSelection) : updater;
    if (onSelectedIdsChange) {
      onSelectedIdsChange(next);
    } else {
      setInternalSelection(next);
    }
  };

  const toggleDensity = () => {
    const next: TableDensity = density === 'compact' ? 'comfortable' : 'compact';
    setDensity(next);
    setStoredTableDensity(next);
  };

  const tableColumns = useMemo<ColumnDef<TData, unknown>[]>(() => {
    if (!selectable) return columns;
    const selectCol: ColumnDef<TData, unknown> = {
      id: '__select',
      enableHiding: false,
      enableSorting: false,
      header: ({ table }) => (
        <Checkbox
          aria-label={t('common.selectPageRows')}
          checked={
            table.getIsAllPageRowsSelected()
              ? true
              : table.getIsSomePageRowsSelected()
                ? 'indeterminate'
                : false
          }
          onCheckedChange={(checked) => table.toggleAllPageRowsSelected(checked)}
        />
      ),
      cell: ({ row }) => (
        <div onClick={(e) => e.stopPropagation()}>
          <Checkbox
            aria-label={t('common.selectRow', { id: row.id })}
            checked={row.getIsSelected()}
            onCheckedChange={(checked) => row.toggleSelected(checked)}
          />
        </div>
      ),
    };
    return [selectCol, ...columns];
  }, [columns, selectable, t]);

  const table = useReactTable({
    data,
    columns: tableColumns,
    getRowId: (row) => row.id,
    getCoreRowModel: getCoreRowModel(),
    manualPagination: true,
    manualSorting: true,
    manualFiltering: true,
    enableRowSelection: selectable,
    state: {
      columnVisibility,
      rowSelection,
    },
    onColumnVisibilityChange: setColumnVisibility,
    onRowSelectionChange: setRowSelection,
  });

  const selectedCount = Object.values(rowSelection).filter(Boolean).length;
  const hasFilters = filterChips.length > 0;
  const rowHeightClass = density === 'compact' ? 'h-[34px] py-1 text-xs' : 'h-[48px] py-2.5 text-sm';

  const handleSortClick = (columnId: string, sortKey?: string) => {
    if (!onSortChange) return;
    const key = sortKey ?? columnId;
    if (sortBy === key) {
      onSortChange(key, sortOrder === 'asc' ? 'desc' : 'asc');
    } else {
      onSortChange(key, 'desc');
    }
  };

  const hideableColumns = table.getAllLeafColumns().filter((c) => c.getCanHide());

  return (
    <div className="min-w-0 space-y-3">
      {/* Toolbar: active filter chips + density & column toggles */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex min-w-0 flex-wrap items-center gap-1.5">
          {filterChips.map((chip) => (
            <span
              key={chip.key}
              className="inline-flex items-center gap-1 rounded-full border border-border-strong bg-secondary px-2.5 py-0.5 text-xs text-foreground"
            >
              <span>{chip.label}</span>
              <button
                type="button"
                onClick={chip.onRemove}
                aria-label={t('common.removeFilter', { label: chip.label })}
                className="rounded-full p-0.5 text-muted-foreground hover:text-foreground"
              >
                <X className="h-3 w-3" aria-hidden="true" />
              </button>
            </span>
          ))}
          {hasFilters && onClearFilters ? (
            <button
              type="button"
              onClick={onClearFilters}
              className="text-xs text-muted-foreground underline-offset-4 hover:text-foreground hover:underline"
            >
              {t('common.clearFilters')}
            </button>
          ) : null}
        </div>

        <div className="flex items-center gap-1.5">
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={toggleDensity}
            aria-label={
              density === 'compact'
                ? t('common.densityCompact')
                : t('common.densityComfortable')
            }
            title={
              density === 'compact'
                ? t('common.densityCompact')
                : t('common.densityComfortable')
            }
          >
            <Rows3 className="h-3.5 w-3.5" aria-hidden="true" />
            <span className="hidden sm:inline">
              {density === 'compact'
                ? t('common.densityCompact')
                : t('common.densityComfortable')}
            </span>
          </Button>

          {hideableColumns.length > 0 ? (
            <DropdownMenu.Root>
              <DropdownMenu.Trigger asChild>
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  aria-label={t('common.columns')}
                  title={t('common.columns')}
                >
                  <Columns3 className="h-3.5 w-3.5" aria-hidden="true" />
                  <span className="hidden sm:inline">{t('common.columns')}</span>
                </Button>
              </DropdownMenu.Trigger>
              <DropdownMenu.Portal>
                <DropdownMenu.Content
                  align="end"
                  sideOffset={4}
                  className="z-50 min-w-[180px] rounded-lg border border-border-strong bg-popover p-1.5 text-popover-foreground shadow-xl"
                >
                  {hideableColumns.map((col) => {
                    const colLabel =
                      typeof col.columnDef.header === 'string' && col.columnDef.header.trim()
                        ? col.columnDef.header
                        : col.id;
                    return (
                      <DropdownMenu.CheckboxItem
                        key={col.id}
                        checked={col.getIsVisible()}
                        onCheckedChange={(checked) => col.toggleVisibility(Boolean(checked))}
                        className="flex cursor-pointer items-center gap-2 rounded-md px-2 py-1.5 text-xs outline-none hover:bg-accent focus:bg-accent"
                      >
                        <span
                          className={cn(
                            'flex h-3.5 w-3.5 items-center justify-center rounded border text-[10px]',
                            col.getIsVisible()
                              ? 'border-primary bg-primary text-primary-foreground'
                              : 'border-border-strong',
                          )}
                        >
                          {col.getIsVisible() ? '✓' : ''}
                        </span>
                        <span>{colLabel}</span>
                      </DropdownMenu.CheckboxItem>
                    );
                  })}
                </DropdownMenu.Content>
              </DropdownMenu.Portal>
            </DropdownMenu.Root>
          ) : null}
        </div>
      </div>

      {/* Multi-page Selection Bulk Action Bar */}
      {selectable && selectedCount > 0 ? (
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-border-strong bg-popover px-3.5 py-2">
          <div className="flex items-center gap-3 text-xs font-medium text-foreground">
            <span className="font-mono tabular-nums">
              {t('common.selectedCount', { count: selectedCount })}
            </span>
            <button
              type="button"
              onClick={() => setRowSelection({})}
              className="text-muted-foreground underline-offset-4 hover:text-foreground hover:underline"
            >
              {t('common.clearSelection')}
            </button>
          </div>
          <div className="flex flex-wrap items-center gap-2">{bulkActions}</div>
        </div>
      ) : null}

      {/* Error Banner */}
      {error ? (
        <div
          role="alert"
          className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-status-danger-border bg-status-danger-bg px-4 py-3 text-xs text-status-danger-fg"
        >
          <span>{error}</span>
          {onRetry ? (
            <Button type="button" variant="outline" size="sm" onClick={onRetry}>
              {t('common.retry')}
            </Button>
          ) : null}
        </div>
      ) : null}

      {/* Table Surface */}
      <div className="w-full overflow-x-auto rounded-lg border border-border bg-card">
        <table className={cn('w-full border-collapse text-left', minTableWidthClass)}>
          <thead>
            {table.getHeaderGroups().map((hg) => (
              <tr
                key={hg.id}
                className="border-b border-border bg-muted/50 text-xs font-medium text-muted-foreground"
              >
                {hg.headers.map((header) => {
                  const metaCfg = header.column.columnDef.meta as
                    | { sortKey?: string; align?: 'left' | 'right' }
                    | undefined;
                  const sortable = Boolean(metaCfg?.sortKey && onSortChange);
                  const isSorted = Boolean(metaCfg?.sortKey && sortBy === metaCfg.sortKey);
                  const ariaSort: 'ascending' | 'descending' | 'none' | undefined = sortable
                    ? isSorted
                      ? sortOrder === 'asc'
                        ? 'ascending'
                        : 'descending'
                      : 'none'
                    : undefined;

                  return (
                    <th
                      key={header.id}
                      scope="col"
                      aria-sort={ariaSort}
                      className={cn(
                        'whitespace-nowrap px-3.5 py-2.5 font-medium',
                        metaCfg?.align === 'right' && 'text-right',
                      )}
                    >
                      {header.isPlaceholder ? null : sortable ? (
                        <button
                          type="button"
                          onClick={() => handleSortClick(header.column.id, metaCfg?.sortKey)}
                          className={cn(
                            'inline-flex items-center gap-1 hover:text-foreground',
                            metaCfg?.align === 'right' && 'flex-row-reverse',
                          )}
                        >
                          <span>
                            {flexRender(header.column.columnDef.header, header.getContext())}
                          </span>
                          {isSorted ? (
                            sortOrder === 'asc' ? (
                              <ArrowUp className="h-3.5 w-3.5" aria-hidden="true" />
                            ) : (
                              <ArrowDown className="h-3.5 w-3.5" aria-hidden="true" />
                            )
                          ) : (
                            <ArrowUpDown className="h-3 w-3 opacity-50" aria-hidden="true" />
                          )}
                        </button>
                      ) : (
                        flexRender(header.column.columnDef.header, header.getContext())
                      )}
                    </th>
                  );
                })}
              </tr>
            ))}
          </thead>
          <tbody>
            {loading ? (
              Array.from({ length: 5 }).map((_, idx) => (
                <tr key={`skel-${idx}`} className="border-b border-border last:border-b-0">
                  {table.getVisibleLeafColumns().map((col) => (
                    <td key={col.id} className={cn('px-3.5', rowHeightClass)}>
                      <div className="h-3.5 w-3/4 animate-pulse rounded bg-muted" />
                    </td>
                  ))}
                </tr>
              ))
            ) : table.getRowModel().rows.length === 0 ? (
              <tr>
                <td
                  colSpan={table.getVisibleLeafColumns().length}
                  className="px-6 py-12 text-center text-sm text-muted-foreground"
                >
                  {hasFilters
                    ? emptyNoMatch ?? (
                        <div className="space-y-2">
                          <p>{t('common.noFilterMatch')}</p>
                          {onClearFilters ? (
                            <Button type="button" variant="outline" size="sm" onClick={onClearFilters}>
                              {t('common.clearFilters')}
                            </Button>
                          ) : null}
                        </div>
                      )
                    : emptyNoData ?? <p>{t('common.noData')}</p>}
                </td>
              </tr>
            ) : (
              table.getRowModel().rows.map((row) => (
                <tr
                  key={row.id}
                  data-row-id={row.original.id}
                  {...(getRowDataAttributes ? getRowDataAttributes(row.original) : undefined)}
                  onClick={onRowClick ? () => onRowClick(row.original) : undefined}
                  className={cn(
                    'border-b border-border last:border-b-0 transition-colors hover:bg-accent/50',
                    onRowClick && 'cursor-pointer',
                    row.getIsSelected() && 'bg-accent/40',
                  )}
                >
                  {row.getVisibleCells().map((cell) => {
                    const metaCfg = cell.column.columnDef.meta as
                      | { align?: 'left' | 'right' }
                      | undefined;
                    return (
                      <td
                        key={cell.id}
                        className={cn(
                          'px-3.5 align-middle',
                          rowHeightClass,
                          metaCfg?.align === 'right' && 'text-right font-mono tabular-nums',
                        )}
                      >
                        {flexRender(cell.column.columnDef.cell, cell.getContext())}
                      </td>
                    );
                  })}
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>

      {/* Pagination Footer */}
      {meta && onPageChange ? (
        <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-muted-foreground">
          <span className="font-mono tabular-nums">
            {t('common.pageOf', {
              page: meta.page,
              totalPages: Math.max(1, meta.totalPages),
              total: meta.total,
            })}
          </span>
          <div className="flex items-center gap-1.5">
            <Button
              type="button"
              variant="outline"
              size="sm"
              disabled={meta.page <= 1 || loading}
              onClick={() => onPageChange(meta.page - 1)}
            >
              {t('common.prev')}
            </Button>
            <Button
              type="button"
              variant="outline"
              size="sm"
              disabled={meta.page >= meta.totalPages || loading}
              onClick={() => onPageChange(meta.page + 1)}
            >
              {t('common.next')}
            </Button>
          </div>
        </div>
      ) : null}
    </div>
  );
}
