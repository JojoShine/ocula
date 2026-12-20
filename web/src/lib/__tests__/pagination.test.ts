import { describe, expect, it } from "vitest";
import {
  buildPaginationMeta,
  optionalPagination,
  samePageScope,
  getVisiblePageNumbers,
  parsePaginationParams,
} from "../pagination";

describe("parsePaginationParams", () => {
  it("returns default values when no query params are provided", () => {
    const params = new URLSearchParams();
    expect(parsePaginationParams(params)).toEqual({
      page: 1,
      pageSize: 20,
      skip: 0,
      take: 20,
    });
  });

  it("supports custom defaultPageSize and computes skip/take", () => {
    const params = new URLSearchParams("page=3&pageSize=15");
    expect(
      parsePaginationParams(params, { defaultPageSize: 10, maxPageSize: 100 })
    ).toEqual({
      page: 3,
      pageSize: 15,
      skip: 30,
      take: 15,
    });
  });

  it("clamps negative, zero, and invalid page or pageSize values", () => {
    expect(
      parsePaginationParams(new URLSearchParams("page=0&pageSize=-5"))
    ).toEqual({
      page: 1,
      pageSize: 1,
      skip: 0,
      take: 1,
    });

    expect(
      parsePaginationParams(new URLSearchParams("page=-9&pageSize=0"))
    ).toEqual({
      page: 1,
      pageSize: 1,
      skip: 0,
      take: 1,
    });

    expect(
      parsePaginationParams(new URLSearchParams("page=abc&pageSize=xyz"), {
        defaultPageSize: 25,
      })
    ).toEqual({
      page: 1,
      pageSize: 25,
      skip: 0,
      take: 25,
    });
  });

  it("caps oversized pageSize at maxPageSize", () => {
    expect(
      parsePaginationParams(new URLSearchParams("page=2&pageSize=9999"))
    ).toEqual({
      page: 2,
      pageSize: 200,
      skip: 200,
      take: 200,
    });

    expect(
      parsePaginationParams(new URLSearchParams("page=1&pageSize=500"), {
        defaultPageSize: 10,
        maxPageSize: 100,
      })
    ).toEqual({
      page: 1,
      pageSize: 100,
      skip: 0,
      take: 100,
    });
  });

  it("falls back to legacy limit param when pageSize is omitted", () => {
    expect(parsePaginationParams(new URLSearchParams("limit=50"))).toEqual({
      page: 1,
      pageSize: 50,
      skip: 0,
      take: 50,
    });

    // pageSize takes precedence over legacy limit
    expect(
      parsePaginationParams(new URLSearchParams("page=2&pageSize=10&limit=50"))
    ).toEqual({
      page: 2,
      pageSize: 10,
      skip: 10,
      take: 10,
    });
  });
});

describe("buildPaginationMeta", () => {
  it("handles zero total items cleanly", () => {
    expect(buildPaginationMeta(0, 1, 20)).toEqual({
      page: 1,
      pageSize: 20,
      total: 0,
      totalPages: 1,
      hasNext: false,
      hasPrev: false,
    });
  });

  it("handles exact multiples of pageSize", () => {
    expect(buildPaginationMeta(40, 1, 20)).toEqual({
      page: 1,
      pageSize: 20,
      total: 40,
      totalPages: 2,
      hasNext: true,
      hasPrev: false,
    });

    expect(buildPaginationMeta(40, 2, 20)).toEqual({
      page: 2,
      pageSize: 20,
      total: 40,
      totalPages: 2,
      hasNext: false,
      hasPrev: true,
    });
  });

  it("handles non-exact totals", () => {
    expect(buildPaginationMeta(41, 2, 20)).toEqual({
      page: 2,
      pageSize: 20,
      total: 41,
      totalPages: 3,
      hasNext: true,
      hasPrev: true,
    });
  });

  it("clamps out-of-range page numbers", () => {
    expect(buildPaginationMeta(45, 99, 20)).toEqual({
      page: 3,
      pageSize: 20,
      total: 45,
      totalPages: 3,
      hasNext: false,
      hasPrev: true,
    });

    expect(buildPaginationMeta(45, -3, 20)).toEqual({
      page: 1,
      pageSize: 20,
      total: 45,
      totalPages: 3,
      hasNext: true,
      hasPrev: false,
    });
  });
});

describe("getVisiblePageNumbers", () => {
  it("returns all pages without ellipsis for small page counts", () => {
    expect(getVisiblePageNumbers(1, 1)).toEqual([1]);
    expect(getVisiblePageNumbers(1, 3)).toEqual([1, 2, 3]);
    expect(getVisiblePageNumbers(3, 5)).toEqual([1, 2, 3, 4, 5]);
    expect(getVisiblePageNumbers(4, 7)).toEqual([1, 2, 3, 4, 5, 6, 7]);
  });

  it("keeps both arrows stationary as the page window moves", () => {
    for (const siblings of [0, 1, 2]) {
      for (const total of [2, 4, 5, 7, 8, 12, 101]) {
        for (let page = 1; page <= total; page++) {
          const tokens = getVisiblePageNumbers(page, total, siblings);
          expect(tokens).toHaveLength(Math.min(total, 5 + siblings * 2));
          expect(tokens).toContain(page);
          expect(tokens[0]).toBe(1);
          expect(tokens.at(-1)).toBe(total);
        }
      }
    }
  });

  it("renders double ellipsis when current page is in the middle", () => {
    expect(getVisiblePageNumbers(5, 10)).toEqual([
      1,
      "ellipsis",
      4,
      5,
      6,
      "ellipsis",
      10,
    ]);
    expect(getVisiblePageNumbers(6, 12, 2)).toEqual([
      1,
      "ellipsis",
      4,
      5,
      6,
      7,
      8,
      "ellipsis",
      12,
    ]);
  });

  it("fills the window at both ends", () => {
    expect(getVisiblePageNumbers(1, 10)).toEqual([1, 2, 3, 4, 5, "ellipsis", 10]);
    expect(getVisiblePageNumbers(10, 10)).toEqual([1, "ellipsis", 6, 7, 8, 9, 10]);
  });
});

describe("opt-in list pagination", () => {
  it("does not add a count query for legacy callers", async () => {
    const result = await optionalPagination(new URLSearchParams(), async () => { throw new Error("unexpected count"); });
    expect(result.range).toEqual({});
    expect(result.pagination).toBeUndefined();
  });

  it("bounds page size and clamps the page after deletion", async () => {
    const result = await optionalPagination(new URLSearchParams("page=9&pageSize=200"), async () => 61);
    expect(result.range).toEqual({skip:50, take:50});
    expect(result.pagination?.page).toBe(2);
  });
});

it("keeps only the same list while a page is pending", () => {
  expect(samePageScope("?page=1&kind=api", "?page=2&kind=api")).toBe(true);
  expect(samePageScope("asset=A&page=1", "asset=B&page=2")).toBe(false);
  expect(samePageScope("page=2&q=a", "page=1&q=b")).toBe(false);
  expect(samePageScope("id=1", "page=1")).toBe(false);
});
