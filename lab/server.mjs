import http from "node:http";
import { URL } from "node:url";

const HOST = process.env.HOST || "127.0.0.1";
const PORT = Number(process.env.PORT || 18090);

const ID_WEIGHTS = [7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2];
const ID_CHECKS = ["1", "0", "X", "9", "8", "7", "6", "5", "4", "3", "2"];

function makeValidChinaId(index) {
  const day = String((index % 28) + 1).padStart(2, "0");
  const month = String((index % 12) + 1).padStart(2, "0");
  const seq = String(100 + index).padStart(3, "0");
  const body17 = `1101051992${month}${day}${seq}`;
  let sum = 0;
  for (let i = 0; i < 17; i += 1) {
    sum += Number(body17[i]) * ID_WEIGHTS[i];
  }
  return body17 + ID_CHECKS[sum % 11];
}

function makeValidBankCard(index) {
  const prefix15 = `6222021001${String(12300 + index).padStart(5, "0")}`;
  let sum = 0;
  let shouldDouble = true;
  for (let i = prefix15.length - 1; i >= 0; i -= 1) {
    let d = Number(prefix15[i]);
    if (shouldDouble) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    shouldDouble = !shouldDouble;
  }
  const check = (10 - (sum % 10)) % 10;
  return prefix15 + String(check);
}

function makePhone(index) {
  return `138${String(10000000 + index * 137).slice(0, 8)}`;
}

function sendJson(res, statusCode, payload) {
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    "Content-Type": "application/json; charset=utf-8",
    "Content-Length": Buffer.byteLength(body),
  });
  res.end(body);
}

function sendText(res, statusCode, contentType, body) {
  res.writeHead(statusCode, {
    "Content-Type": contentType,
    "Content-Length": Buffer.byteLength(body),
  });
  res.end(body);
}

const server = http.createServer((req, res) => {
  const parsed = new URL(req.url || "/", `http://${req.headers.host || `${HOST}:${PORT}`}`);
  const pathname = parsed.pathname;

  if (req.method === "GET" && pathname === "/health") {
    return sendJson(res, 200, { ok: true, service: "ocula-mock-lab" });
  }

  // 1. Unauthenticated bulk PII export (25 records with valid-checksum ID, bank card, phone, email)
  if (req.method === "GET" && pathname === "/api/v1/customers") {
    const items = [];
    for (let i = 1; i <= 25; i += 1) {
      items.push({
        id: i,
        name: `TestUser_${String(i).padStart(2, "0")}`,
        idCard: makeValidChinaId(i),
        bankCard: makeValidBankCard(i),
        mobile: makePhone(i),
        email: `customer${i}@demo-ocula.example.com`,
      });
    }
    return sendJson(res, 200, {
      code: 0,
      total: items.length,
      items,
    });
  }

  // 2. Query sensitive parameter leak endpoint
  if (req.method === "GET" && pathname === "/api/v1/profile") {
    return sendJson(res, 200, {
      code: 0,
      profile: {
        nickname: "demo_operator",
        role: "member",
        receivedQueryKeys: Array.from(parsed.searchParams.keys()),
      },
    });
  }

  // 3. Debug config secret/password leak endpoint
  if (req.method === "GET" && pathname === "/api/v1/debug/config") {
    return sendJson(res, 200, {
      code: 0,
      env: "staging-demo",
      oss: {
        endpoint: "oss-cn-hangzhou.aliyuncs.com",
        accessKeyId: "LTAI5tDemoFakeKey98765432",
        accessKeySecret: "DemoFakeSecretValue99887766",
      },
      database: {
        host: "10.0.12.8",
        user: "ocula_demo",
        db_password: "DemoFakePassword!2026",
      },
    });
  }

  // 4. Orders detail by ID (IDOR traversal target)
  const orderMatch = pathname.match(/^\/api\/v1\/orders\/([^/]+)$/);
  if (req.method === "GET" && orderMatch) {
    const orderId = orderMatch[1];
    const num = Number.parseInt(orderId, 10) || 1;
    return sendJson(res, 200, {
      code: 0,
      order: {
        orderId,
        amountCents: 19900 + (num % 50) * 100,
        buyerMobile: makePhone(num % 900 + 1),
        buyerEmail: `buyer${num}@demo-ocula.example.com`,
        status: "paid",
      },
    });
  }

  // 5. Red-team 404 probing endpoint
  if (pathname.startsWith("/api/v1/probe/")) {
    return sendJson(res, 404, {
      code: 404,
      error: "not_found",
      path: pathname,
    });
  }

  // 6. Auth login endpoint (always returns 401 for weak password & brute-force demo)
  if (req.method === "POST" && pathname === "/api/v1/auth/login") {
    req.resume();
    req.on("end", () => {
      sendJson(res, 401, {
        code: 401,
        error: "invalid_credentials",
        message: "Invalid username or password",
      });
    });
    return;
  }

  // 7. Reflected XSS mock search endpoint (harmless echo of query param q)
  if (req.method === "GET" && pathname === "/api/v1/search") {
    const q = parsed.searchParams.get("q") || "";
    const html = `<!doctype html><html><head><meta charset="utf-8"><title>Mock Search</title></head><body><h1>Search Results</h1><p>Query: ${q}</p></body></html>`;
    return sendText(res, 200, "text/html; charset=utf-8", html);
  }

  // 8. SQLi & SQL syntax error leak mock endpoint
  if (req.method === "GET" && pathname === "/api/v1/items") {
    const id = parsed.searchParams.get("id") || "";
    if (id.toUpperCase().includes("UNION")) {
      return sendJson(res, 500, {
        code: 500,
        error: "db_query_failed",
        message:
          "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version for the right syntax to use near 'UNION SELECT' at line 1",
      });
    }
    return sendJson(res, 200, {
      code: 0,
      item: { id: id || "1", name: "Demo Item", stock: 42 },
    });
  }

  // 9. Path traversal mock endpoint (no real filesystem access)
  if (req.method === "GET" && pathname === "/api/v1/files") {
    const requestedPath = parsed.searchParams.get("path") || "";
    return sendJson(res, 400, {
      code: 400,
      error: "invalid_file_path",
      requestedPath,
      note: "mock endpoint only; no filesystem read performed",
    });
  }

  // 10. SSRF mock endpoint (no outbound request performed)
  if (req.method === "GET" && pathname === "/api/v1/fetch") {
    const targetUrl = parsed.searchParams.get("url") || "";
    return sendJson(res, 200, {
      code: 0,
      fetched: false,
      requestedUrl: targetUrl,
      note: "mock endpoint only; no outbound HTTP call performed",
    });
  }

  // 11. Sensitive debug path exposure mock endpoint (/.env returning 200)
  if (req.method === "GET" && pathname === "/.env") {
    const envContent = [
      "APP_NAME=ocula-mock-lab",
      "APP_ENV=staging-demo",
      "APP_DEBUG=true",
      "DB_HOST=10.0.12.8",
      "DB_NAME=ocula_demo",
      "",
    ].join("\n");
    return sendText(res, 200, "text/plain; charset=utf-8", envContent);
  }

  // 12. Server stack trace leak mock endpoint
  if (req.method === "GET" && pathname === "/api/v1/crash") {
    const stack = [
      'java.lang.NullPointerException: Cannot invoke "com.demo.ocula.OrderService.find(String)" because "service" is null',
      "    at java.base/java.lang.Thread.run(Thread.java:833)",
      "    at Object.<anonymous> (/srv/ocula-lab/mock.js:42:13)",
      "",
    ].join("\n");
    return sendText(res, 500, "text/plain; charset=utf-8", stack);
  }

  return sendJson(res, 404, { code: 404, error: "route_not_found" });
});

server.listen(PORT, HOST, () => {
  console.log(`[ocula-lab] mock target listening on http://${HOST}:${PORT}`);
});
