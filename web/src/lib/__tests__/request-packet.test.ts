import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { RequestPacketView } from "../../components/RequestPacketView";
import {
  formatRawHttpRequest,
  formatRawHttpResponse,
  visibleResponseMatches,
  sanitizeRequestBodyPreview,
} from "../request-packet";

describe("request packet preview", () => {
  it("locates only visible scalar hits across a full page of projected rows", () => {
    const rows = Array.from({length:20}, (_,i)=>({
      mobile:String(13800000000+i), params:"[已遮蔽]", status:1, token:"[filtered]",
    }));
    const paths=["$.rows[*].mobile","$.rows[*].params","$.rows[*].token"];
    const result=visibleResponseMatches(JSON.stringify({rows}),paths);
    expect(result).toHaveLength(20);
    expect(result[19]).toEqual({path:"$.rows[19].mobile",value:rows[19].mobile});
    expect(visibleResponseMatches(JSON.stringify({rows:[{mobile:"[已遮蔽]",params:{id:1}}]}),paths)).toEqual([]);
    expect(visibleResponseMatches("truncated",paths)).toEqual([]);
    expect(visibleResponseMatches(undefined,paths)).toEqual([]);
  });
  it("shows password and authorization field names without credential values when only a masked preview is available", () => {
    const bodyPreview = sanitizeRequestBodyPreview({
      kind: "json",
      shape:
        '{"password":"fixture-password","token":"fixture-token","payload":{"fixture-key":"fixture-value"}}',
    });
    const html = renderToStaticMarkup(
      React.createElement(RequestPacketView, {
        method: "POST",
        path: "/surveys/api/auth/login?name=fixture-query-value",
        httpStatus: 200,
        maskedResponseSnippet: '{"ok":true}',
        request: {
          queryKeys: ["name"],
          bodyPreview,
          headerKeys: ["content-type", "cookie", "authorization"],
          contentType: "application/json; private=fixture-query-secret",
          cookie: "fixture-cookie",
        },
      })
    );
    expect(html).not.toContain("历史旧证据");
    expect(html).toContain("查询参数名");
    expect(html).toContain("响应片段（脱敏）");
    expect(html).toContain("HTTP 200");
    expect(html).toContain("true");
    expect(html).toContain("POST /surveys/api/auth/login");
    expect(html).toContain("content-type: application/json");
    expect(html).toContain("cookie: [已遮蔽]");
    expect(html).toContain("authorization: [已遮蔽]");
    expect(html).toContain("password");
    expect(html).not.toContain("fixture-");
    expect(html).not.toContain("<details");
  });

  it("shows selected business fields in place without treating them as a full HTTP capture", () => {
    const html = renderToStaticMarkup(React.createElement(RequestPacketView, {
      method: "POST",
      path: "/orders",
      request: { headerKeys: ["Authorization", "Content-Type", "Cookie"], contentType: "application/json" },
      businessPacket: {
        requestHeaders: { "content-type": "application/json; charset=UTF-8", "accept-encoding": "gzip, br",
          authorization: "Bearer fixture", cookie: "fixture", "x-unknown": "fixture" },
        requestBody: '{"filters.pageIndex":3}', responseBody: '{"menuName":"订单管理"}',
      },
    }));
    expect(html).toContain("content-type: application/json; charset=UTF-8");
    expect(html).toContain("accept-encoding: gzip, br");
    expect(html).toContain("authorization: [已遮蔽]");
    expect(html).toContain("filters.pageIndex");
    expect(html).toContain("订单管理");
    expect(html).not.toMatch(/fixture|完整请求报文|请求体（脱敏字段结构）/);
  });

  it("states when the historical request had no recorded header or body", () => {
    const html = renderToStaticMarkup(
      React.createElement(RequestPacketView, {
        method: "POST",
        path: "/surveys/api/auth/login",
        request: { plaintextHttp: { scope: "loopback" } },
      })
    );
    expect(html).toContain("这条证据未记录请求头");
    expect(html).toContain("这条证据未记录请求体");
    expect(html).toContain("这条证据未记录响应片段");
  });

  it("formats raw HTTP request verbatim with Authorization, Cookie, and pretty JSON option", () => {
    const raw = {
      requestLine: "POST /api/v1/auth/login?from=portal HTTP/1.1",
      requestHeaders: {
        Host: "api.internal.local",
        Authorization: "Bearer raw-jwt-token-123",
        Cookie: "sid=abc123; theme=dark",
        "X-Trace-Id": "trace-999",
      },
      requestBody: '{"username":"admin","password":"plain-secret-value"}',
    };

    const plain = formatRawHttpRequest(raw);
    expect(plain).toBe(
      [
        "POST /api/v1/auth/login?from=portal HTTP/1.1",
        "Host: api.internal.local",
        "Authorization: Bearer raw-jwt-token-123",
        "Cookie: sid=abc123; theme=dark",
        "X-Trace-Id: trace-999",
        "",
        '{"username":"admin","password":"plain-secret-value"}',
      ].join("\n")
    );
    expect(plain).not.toContain("[已遮蔽]");
    expect(plain).not.toContain("[值未记录]");

    const pretty = formatRawHttpRequest(raw, { prettyJson: true });
    expect(pretty).toContain('  "username": "admin"');
    expect(pretty).toContain('  "password": "plain-secret-value"');
  });

  it("constructs fallback request line with queryString or falls back to requestSnippet", () => {
    const constructed = formatRawHttpRequest(
      {
        queryString: "page=2&size=20",
        requestHeaders: { Host: "example.com" },
      },
      { fallbackMethod: "GET", fallbackPath: "/api/users" }
    );
    expect(constructed).toBe(
      ["GET /api/users?page=2&size=20 HTTP/1.1", "Host: example.com"].join("\n")
    );

    const snippetPretty = formatRawHttpRequest(
      { requestSnippet: '{"a":1,"b":2}' },
      { prettyJson: true }
    );
    expect(snippetPretty).toBe('{\n  "a": 1,\n  "b": 2\n}');
  });

  it("formats raw HTTP response verbatim with Set-Cookie and pretty JSON option", () => {
    const raw = {
      responseStatus: 200,
      responseHeaders: {
        "Content-Type": "application/json",
        "Set-Cookie": "session=xyz789; Path=/; HttpOnly",
        "X-Request-Id": "req-42",
      },
      responseBody: '{"ok":true,"token":"resp-token-val"}',
    };

    const plain = formatRawHttpResponse(raw);
    expect(plain).toBe(
      [
        "HTTP/1.1 200",
        "Content-Type: application/json",
        "Set-Cookie: session=xyz789; Path=/; HttpOnly",
        "X-Request-Id: req-42",
        "",
        '{"ok":true,"token":"resp-token-val"}',
      ].join("\n")
    );
    expect(plain).not.toContain("[已遮蔽]");

    const pretty = formatRawHttpResponse(raw, { prettyJson: true });
    expect(pretty).toContain('  "token": "resp-token-val"');

    const snippetFallback = formatRawHttpResponse(
      { responseSnippet: '{"phone":"13800138000"}' },
      { prettyJson: true }
    );
    expect(snippetFallback).toBe('{\n  "phone": "13800138000"\n}');
  });

  it("renders full raw HTTP request and response expanded by default with truncation notice", () => {
    const html = renderToStaticMarkup(
      React.createElement(RequestPacketView, {
        method: "POST",
        path: "/api/login",
        httpStatus: 200,
        rawPacket: {
          requestLine: "POST /api/login HTTP/1.1",
          requestHeaders: {
            Host: "app.example.local",
            Authorization: "Bearer full-token-visible",
            Cookie: "ocula_sid=visible-cookie",
          },
          requestBody: '{"user":"alice","pass":"123456"}',
          responseStatus: 200,
          responseHeaders: {
            "Set-Cookie": "auth=fresh-cookie; HttpOnly",
          },
          responseBody: '{"status":"ok","phone":"13800138000"}',
          truncated: true,
        },
      })
    );

    expect(html).not.toContain("<details");
    expect(html).toContain("完整请求报文");
    expect(html).toContain("完整响应报文");
    expect(html).toContain("复制请求报文");
    expect(html).toContain("复制响应报文");
    expect(html).toContain("格式化 JSON");
    expect(html).toContain("展开全高");
    expect(html).toContain("超过单条 128 KB 上限，已完整保留前段");
    expect(html).toContain("Authorization: Bearer full-token-visible");
    expect(html).toContain("Cookie: ocula_sid=visible-cookie");
    expect(html).toContain("Set-Cookie: auth=fresh-cookie; HttpOnly");
    expect(html).toContain("13800138000");
  });
});
