/*
 * Ported from foru17/neko-master@a45e01de4f78 (MIT)
 * Source: apps/web/components/features/stats/table/ip-stats-table.tsx,
 *         apps/web/components/features/stats/table/domain-stats-table.tsx
 * Extracted shared pagination, sorting, and search state controller.
 */

import { useEffect, useMemo, useState } from "react";
import type { PageSize, SortOrder } from "@/lib/stats-utils";

interface UseStatsTableStateOptions<T, K extends string> {
  items: T[];
  mode: "local" | "remote";
  defaultSortKey: K;
  controlledPageSize?: PageSize;
  onPageSizeChange?: (size: PageSize) => void;
  searchValue?: string;
  onSearchChange?: (value: string) => void;
  sortKeyValue?: K;
  sortOrderValue?: SortOrder;
  onSortChange?: (key: K) => void;
  pageValue?: number;
  totalValue?: number;
  onPageChange?: (page: number) => void;
  contextKey?: string;
  filterItem: (item: T, queryLower: string) => boolean;
  compareItems: (a: T, b: T, sortKey: K) => number;
}

/**
 * 域名表与 IP 表共享的分页、排序与筛选控制器（同时支持 local 与 remote 受控模式）。
 */
export function useStatsTableState<T, K extends string>({
  items,
  mode,
  defaultSortKey,
  controlledPageSize,
  onPageSizeChange,
  searchValue,
  onSearchChange,
  sortKeyValue,
  sortOrderValue,
  onSortChange,
  pageValue,
  totalValue,
  onPageChange,
  contextKey,
  filterItem,
  compareItems,
}: UseStatsTableStateOptions<T, K>) {
  const isRemoteMode = mode === "remote";

  const [internalPage, setInternalPage] = useState(1);
  const [internalPageSize, setInternalPageSize] = useState<PageSize>(10);
  const [internalSearch, setInternalSearch] = useState("");
  const [internalSortKey, setInternalSortKey] = useState<K>(defaultSortKey);
  const [internalSortOrder, setInternalSortOrder] = useState<SortOrder>("desc");

  const pageSize = controlledPageSize ?? internalPageSize;
  const page = isRemoteMode ? (pageValue ?? 1) : internalPage;
  const search = isRemoteMode ? (searchValue ?? "") : internalSearch;
  const sortKey = isRemoteMode
    ? (sortKeyValue ?? defaultSortKey)
    : internalSortKey;
  const sortOrder = isRemoteMode
    ? (sortOrderValue ?? "desc")
    : internalSortOrder;

  useEffect(() => {
    if (!isRemoteMode) {
      setInternalPage(1);
      setInternalSearch("");
      setInternalSortKey(defaultSortKey);
      setInternalSortOrder("desc");
    }
  }, [contextKey, isRemoteMode, defaultSortKey]);

  useEffect(() => {
    if (!isRemoteMode) {
      setInternalPage(1);
    }
  }, [pageSize, isRemoteMode]);

  const processedLocal = useMemo(() => {
    if (isRemoteMode) return items;
    const q = search.trim().toLowerCase();
    const filtered = q ? items.filter((item) => filterItem(item, q)) : items;
    return [...filtered].sort((a, b) => {
      const cmp = compareItems(a, b, sortKey);
      return sortOrder === "asc" ? cmp : -cmp;
    });
  }, [items, isRemoteMode, search, sortKey, sortOrder, filterItem, compareItems]);

  const totalCount = isRemoteMode
    ? (totalValue ?? items.length)
    : processedLocal.length;
  const totalPages = Math.max(1, Math.ceil(totalCount / pageSize));
  const safePage = Math.min(page, totalPages);

  const visibleRows = useMemo(() => {
    if (isRemoteMode) return items;
    const start = (safePage - 1) * pageSize;
    return processedLocal.slice(start, start + pageSize);
  }, [isRemoteMode, items, processedLocal, safePage, pageSize]);

  const handleSort = (key: K) => {
    if (isRemoteMode) {
      onSortChange?.(key);
      return;
    }
    if (internalSortKey === key) {
      setInternalSortOrder((prev) => (prev === "asc" ? "desc" : "asc"));
    } else {
      setInternalSortKey(key);
      setInternalSortOrder("desc");
    }
    setInternalPage(1);
  };

  const handleSearch = (val: string) => {
    if (isRemoteMode) {
      onSearchChange?.(val);
      onPageChange?.(1);
    } else {
      setInternalSearch(val);
      setInternalPage(1);
    }
  };

  const handlePageSize = (size: PageSize) => {
    if (onPageSizeChange) {
      onPageSizeChange(size);
    } else {
      setInternalPageSize(size);
    }
    if (isRemoteMode) {
      onPageChange?.(1);
    } else {
      setInternalPage(1);
    }
  };

  const handlePage = (nextPage: number) => {
    const clamped = Math.max(1, Math.min(totalPages, nextPage));
    if (isRemoteMode) {
      onPageChange?.(clamped);
    } else {
      setInternalPage(clamped);
    }
  };

  return {
    isRemoteMode,
    pageSize,
    search,
    sortKey,
    sortOrder,
    processedLocal,
    visibleRows,
    totalCount,
    totalPages,
    safePage,
    handleSort,
    handleSearch,
    handlePageSize,
    handlePage,
  };
}
