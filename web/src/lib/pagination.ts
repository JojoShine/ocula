export interface PaginationMeta {
  page: number;
  pageSize: number;
  total: number;
  totalPages: number;
  hasNext: boolean;
  hasPrev: boolean;
}

export interface ParsedPaginationParams {
  page: number;
  pageSize: number;
  skip: number;
  take: number;
}

export interface ParsePaginationOptions {
  defaultPageSize?: number;
  maxPageSize?: number;
}

export type PageToken = number | "ellipsis";

function parseNumericParam(raw: string | null): number | null {
  if (raw === null) return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;
  const num = Number(trimmed);
  if (!Number.isFinite(num)) return null;
  return Math.trunc(num);
}

export function parsePaginationParams(
  searchParams: URLSearchParams,
  opts?: ParsePaginationOptions
): ParsedPaginationParams {
  const maxPageSize = Math.max(1, Math.trunc(opts?.maxPageSize ?? 200));
  const defaultPageSize = Math.min(
    maxPageSize,
    Math.max(1, Math.trunc(opts?.defaultPageSize ?? 20))
  );

  const parsedPage = parseNumericParam(searchParams.get("page"));
  const page = parsedPage === null ? 1 : Math.max(1, parsedPage);

  const rawPageSize = searchParams.get("pageSize");
  const rawLimit = searchParams.get("limit");
  const hasPageSize = rawPageSize !== null && rawPageSize.trim() !== "";
  const parsedPageSize = hasPageSize
    ? parseNumericParam(rawPageSize)
    : parseNumericParam(rawLimit);

  const pageSize =
    parsedPageSize === null
      ? defaultPageSize
      : Math.min(maxPageSize, Math.max(1, parsedPageSize));

  const skip = (page - 1) * pageSize;
  const take = pageSize;

  return { page, pageSize, skip, take };
}

export function buildPaginationMeta(
  total: number,
  page: number,
  pageSize: number
): PaginationMeta {
  const safeTotal = Number.isFinite(total) ? Math.max(0, Math.trunc(total)) : 0;
  const safePageSize = Number.isFinite(pageSize)
    ? Math.max(1, Math.trunc(pageSize))
    : 20;
  const totalPages = Math.max(1, Math.ceil(safeTotal / safePageSize));
  const rawPage = Number.isFinite(page) ? Math.trunc(page) : 1;
  const safePage = Math.min(Math.max(1, rawPage), totalPages);

  return {
    page: safePage,
    pageSize: safePageSize,
    total: safeTotal,
    totalPages,
    hasNext: safePage < totalPages,
    hasPrev: safePage > 1,
  };
}

// Existing API consumers that omit page still receive the complete list.
export async function optionalPagination(params: URLSearchParams, count: () => Promise<number>) {
  const range: { skip?: number; take?: number } = {};
  if (!params.has("page")) return { range, pagination: undefined };
  const { page, pageSize } = parsePaginationParams(params, { defaultPageSize: 10, maxPageSize: 50 });
  const pagination = buildPaginationMeta(await count(), page, pageSize);
  range.skip = (pagination.page - 1) * pageSize;
  range.take = pageSize;
  return { range, pagination };
}

export function getVisiblePageNumbers(
  currentPage: number,
  totalPages: number,
  siblingCount = 1
): PageToken[] {
  const safeTotal = Number.isFinite(totalPages)
    ? Math.max(1, Math.trunc(totalPages))
    : 1;
  if (safeTotal === 1) return [1];

  const safeCurrent = Number.isFinite(currentPage)
    ? Math.min(Math.max(1, Math.trunc(currentPage)), safeTotal)
    : 1;
  const safeSiblings = Number.isFinite(siblingCount)
    ? Math.max(0, Math.trunc(siblingCount))
    : 1;

  const pageSet = new Set<number>([1, safeTotal]);
  const windowStart = Math.max(1, safeCurrent - safeSiblings);
  const windowEnd = Math.min(safeTotal, safeCurrent + safeSiblings);
  for (let p = windowStart; p <= windowEnd; p += 1) {
    pageSet.add(p);
  }

  const sortedPages = Array.from(pageSet).sort((a, b) => a - b);
  const tokens: PageToken[] = [];

  for (let i = 0; i < sortedPages.length; i += 1) {
    const current = sortedPages[i];
    if (i > 0) {
      const prev = sortedPages[i - 1];
      const gap = current - prev - 1;
      if (gap === 1) {
        tokens.push(prev + 1);
      } else if (gap > 1) {
        tokens.push("ellipsis");
      }
    }
    tokens.push(current);
  }

  return tokens;
}
