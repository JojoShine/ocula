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

  // Keep a constant number of slots, including both end pages and gaps.
  const slots = safeSiblings * 2 + 5;
  if (safeTotal <= slots) return Array.from({ length: safeTotal }, (_, i) => i + 1);
  const left = safeCurrent > safeSiblings + 3;
  const right = safeCurrent < safeTotal - safeSiblings - 2;
  const start = !left ? 2 : !right ? safeTotal - slots + 3 : safeCurrent - safeSiblings;
  const end = !right ? safeTotal - 1 : !left ? slots - 2 : safeCurrent + safeSiblings;
  const tokens: PageToken[] = [1];
  if (left) tokens.push("ellipsis");
  for (let n = start; n <= end; n++) tokens.push(n);
  if (right) tokens.push("ellipsis");
  return [...tokens, safeTotal];
}

// Only reuse the layout while switching pages of the same filtered list.
export function samePageScope(previous: string, next: string) {
  const scope = (query: string) => {
    const params = new URLSearchParams(query);
    params.delete("page");
    return params.toString();
  };
  return previous === next || scope(previous) === scope(next);
}
