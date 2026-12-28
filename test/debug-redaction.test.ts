import { afterEach, describe, expect, it, vi } from "vitest";
import { SpaceXSI } from "../src/index.js";
import { formatCurl } from "../src/http.js";
import type { RequestHeaders } from "../src/types.js";
import { completedResponse, createBody, jsonResponse, mockFetch } from "./helpers.js";

// Gateway credential headers from issue #46, plus other gateway, proxy, and signing credentials
// that a denylist keyed on header names can miss.
const LEAKY_HEADERS: Array<[string, string]> = [
  ["Ocp-Apim-Subscription-Key", "APIM-SECRET-1"],
  ["x-functions-key", "AZFUNC-SECRET-2"],
  ["X-Vercel-Protection-Bypass", "VERCEL-SECRET-5"],
  ["x-signature", "SIG-SECRET-7"],
  ["Proxy-Authorization", "Basic UFJPWFktU0VDUkVULTg"],
  ["Cookie", "sid=COOKIE-SECRET-9"],
  ["Set-Cookie", "sid=SETCOOKIE-SECRET-10"],
  ["X-Api-Key", "XAPIKEY-SECRET-11"],
  ["Api-Key", "APIKEY-SECRET-12"],
  ["X-Auth-Token", "AUTHTOKEN-SECRET-13"],
  ["X-Goog-Api-Key", "GOOG-SECRET-14"],
  ["X-Amz-Security-Token", "AWS-SECRET-6"],
  ["CF-Access-Client-Secret", "CFACCESS-SECRET-15"],
  ["cf-aig-authorization", "Bearer CF-SECRET-4"],
  ["x-portkey-api-key", "PORTKEY-SECRET-3"],
  ["X-Goog-Iap-Jwt-Assertion", "IAP-SECRET-16"],
  ["X-Amz-Date", "AMZDATE-17"],
  ["X-Hub-Signature-256", "HUBSIG-SECRET-18"],
  ["Fastly-Key", "FASTLY-SECRET-19"],
  ["X-Shopify-Access-Token", "SHOPIFY-SECRET-20"],
  ["X-Custom-Gateway", "UNKNOWN-SECRET-21"],
  ["x-forwarded-client-cert", "CERT-SECRET-22"],
  ["DPoP", "DPOP-SECRET-23"],
  ["X-Hasura-Admin-Secret", "HASURA-SECRET-24"],
  ["X-Kong-Key", "KONG-SECRET-25"],
  ["Authentication", "AUTHN-SECRET-26"],
];

const SAFE_HEADERS: Array<[string, string]> = [
  ["accept", "application/json"],
  ["accept-encoding", "gzip, br"],
  ["content-type", "application/json"],
  ["content-length", "42"],
  ["user-agent", "xai-sdk/0.0.0 (typescript)"],
  ["x-client-request-id", "11111111-2222-3333-4444-555555555555"],
  ["xai-sdk-version", "typescript/0.0.0"],
  ["xai-sdk-language", "node/24.24"],
];

function leaked(output: string, secrets: Array<string>): Array<string> {
  return secrets.filter((s) => output.includes(s));
}

describe("formatCurl header redaction (issue #46)", () => {
  it("redacts gateway credential headers that a denylist misses", () => {
    const curl = formatCurl(
      "GET",
      "https://gw.example.com/v1/files",
      new Headers({
        "Ocp-Apim-Subscription-Key": "APIM-SECRET-1",
        "x-functions-key": "AZFUNC-SECRET-2",
        "X-Vercel-Protection-Bypass": "VERCEL-SECRET-5",
        "x-signature": "SIG-SECRET-7",
        accept: "application/json",
        "content-type": "application/json",
      }),
    );
    expect(leaked(curl, ["APIM-SECRET-1", "AZFUNC-SECRET-2", "VERCEL-SECRET-5", "SIG-SECRET-7"])).toEqual([]);
    expect(curl).toContain("ocp-apim-subscription-key: [REDACTED]");
    expect(curl).toContain("x-functions-key: [REDACTED]");
    expect(curl).toContain("x-vercel-protection-bypass: [REDACTED]");
    expect(curl).toContain("x-signature: [REDACTED]");
    expect(curl).toContain("accept: application/json");
    expect(curl).toContain("content-type: application/json");
  });

  it("redacts every non-allowlisted credential header regardless of name casing", () => {
    for (const [name, value] of LEAKY_HEADERS) {
      for (const variant of [name, name.toLowerCase(), name.toUpperCase()]) {
        const curl = formatCurl("POST", "https://gw.example.com/v1/responses", new Headers([[variant, value]]));
        expect(leaked(curl, [value, value.replace(/^Bearer /, "")]), variant).toEqual([]);
        expect(curl).toContain(`${variant.toLowerCase()}: [REDACTED]`);
      }
    }
  });

  it("keeps allowlisted non-secret headers visible regardless of name casing", () => {
    for (const [name, value] of SAFE_HEADERS) {
      for (const variant of [name, name.toUpperCase()]) {
        const curl = formatCurl("GET", "https://gw.example.com/v1/models", new Headers([[variant, value]]));
        expect(curl, variant).toContain(`${name}: ${value}`);
      }
    }
  });

  it("does not treat allowlist lookalike names as safe", () => {
    const lookalikes: Array<[string, string]> = [
      ["accept-secret", "LOOK-1"],
      ["x-accept", "LOOK-2"],
      ["content-type-key", "LOOK-3"],
      ["x-user-agent", "LOOK-4"],
      ["xai-sdk-token", "LOOK-5"],
      ["xai-sdk", "LOOK-6"],
      ["x-client-request-id-secret", "LOOK-7"],
      ["accept ", "LOOK-8"],
    ];
    for (const [name, value] of lookalikes) {
      let headers: Headers;
      try {
        headers = new Headers([[name, value]]);
      } catch {
        continue; // Invalid header names can never reach the debug output.
      }
      const curl = formatCurl("GET", "https://gw.example.com/v1/models", headers);
      expect(curl, name).not.toContain(value);
    }
  });

  it("keeps the Bearer scheme only for authorization and redacts other schemes fully", () => {
    const bearer = formatCurl("GET", "https://gw.example.com/v1", new Headers({ Authorization: "Bearer AUTH-SECRET-A" }));
    expect(bearer).toContain("authorization: Bearer [REDACTED]");
    expect(bearer).not.toContain("AUTH-SECRET-A");

    const upper = formatCurl("GET", "https://gw.example.com/v1", new Headers({ authorization: "BEARER AUTH-SECRET-B" }));
    expect(upper).toContain("authorization: Bearer [REDACTED]");
    expect(upper).not.toContain("AUTH-SECRET-B");

    for (const value of ["Basic QkFTSUMtU0VDUkVULUM", "Token TOKEN-SECRET-D", "AUTH-SECRET-E", "Bearer"]) {
      const curl = formatCurl("GET", "https://gw.example.com/v1", new Headers({ authorization: value }));
      expect(curl, value).toContain("authorization: [REDACTED]");
      expect(curl, value).not.toContain(value.replace(/^(Basic|Token) /, ""));
    }

    // A Bearer-looking value on another sensitive header must not keep anything after the scheme.
    const other = formatCurl("GET", "https://gw.example.com/v1", new Headers({ "cf-aig-authorization": "Bearer CF-SECRET-F" }));
    expect(other).toContain("cf-aig-authorization: [REDACTED]");
    expect(other).not.toContain("CF-SECRET-F");
  });

  it("redacts every value of repeated and multi-value headers", () => {
    const headers = new Headers();
    headers.append("x-functions-key", "MULTI-SECRET-1");
    headers.append("X-Functions-Key", "MULTI-SECRET-2");
    headers.append("set-cookie", "a=SETCOOKIE-MULTI-1");
    headers.append("set-cookie", "b=SETCOOKIE-MULTI-2");
    headers.append("accept", "application/json");
    headers.append("accept", "text/plain");
    const curl = formatCurl("GET", "https://gw.example.com/v1", headers);
    expect(leaked(curl, ["MULTI-SECRET-1", "MULTI-SECRET-2", "SETCOOKIE-MULTI-1", "SETCOOKIE-MULTI-2"])).toEqual([]);
    expect(curl).toContain("accept: application/json, text/plain");
  });

  it("handles empty header values without printing secrets or throwing", () => {
    const headers = new Headers([
      ["x-functions-key", ""],
      ["authorization", ""],
      ["content-type", ""],
    ]);
    const curl = formatCurl("GET", "https://gw.example.com/v1", headers);
    expect(curl).toContain("x-functions-key: [REDACTED]");
    expect(curl).toContain("authorization: [REDACTED]");
    expect(curl).toContain("content-type: ");
  });

  it("escapes quotes in visible values and never prints redacted values with quotes", () => {
    const headers = new Headers([
      ["user-agent", "agent/'quoted'"],
      ["x-signature", "SIG/'QUOTED'-SECRET"],
    ]);
    const curl = formatCurl("GET", "https://gw.example.com/v1", headers);
    expect(curl).toContain("user-agent: agent/" + "'" + "\\'" + "'" + "quoted" + "'" + "\\'" + "'");
    expect(curl).not.toContain("QUOTED'-SECRET");
  });

  it("rejects CR or LF in header values, so a value cannot inject a fake curl line", () => {
    for (const value of ["a\r\n  -H 'authorization: INJECT'", "a\nx-functions-key: INJECT", "a\rb"]) {
      expect(() => new Headers([["accept", value]])).toThrow();
      expect(() => new Headers([["x-functions-key", value]])).toThrow();
    }
  });

  it("does not mutate the headers it formats", () => {
    const headers = new Headers([
      ["authorization", "Bearer MUT-SECRET-1"],
      ["Ocp-Apim-Subscription-Key", "MUT-SECRET-2"],
      ["accept", "application/json"],
    ]);
    const before = [...headers.entries()];
    formatCurl("POST", "https://gw.example.com/v1", headers, "{}");
    expect([...headers.entries()]).toEqual(before);
    expect(headers.get("authorization")).toBe("Bearer MUT-SECRET-1");
    expect(headers.get("ocp-apim-subscription-key")).toBe("MUT-SECRET-2");
  });

  it("still omits request bodies and redacts URL credentials", () => {
    const userinfo = ["fixture-user", "fixture-password"].join(":");
    const curl = formatCurl(
      "POST",
      `https://${userinfo}@gw.example.com/v1/responses?api_key=URL-SECRET`,
      new Headers({ "x-functions-key": "AZFUNC-SECRET-2" }),
      '{"prompt":"BODY-SECRET"}',
    );
    expect(curl).not.toContain("fixture-password");
    expect(curl).not.toContain("URL-SECRET");
    expect(curl).not.toContain("BODY-SECRET");
    expect(curl).not.toContain("AZFUNC-SECRET-2");
    expect(curl).toContain("Request body omitted");
  });
});

describe("XAI_DEBUG output from real requests (issue #46)", () => {
  const prev = process.env.XAI_DEBUG;

  afterEach(() => {
    vi.restoreAllMocks();
    if (prev === undefined) delete process.env.XAI_DEBUG;
    else process.env.XAI_DEBUG = prev;
  });

  function captureStderr(): Array<string> {
    const lines: Array<string> = [];
    const record = (...args: Array<unknown>) => {
      lines.push(args.map(String).join(" "));
    };
    vi.spyOn(console, "error").mockImplementation(record);
    vi.spyOn(console, "log").mockImplementation(record);
    vi.spyOn(console, "warn").mockImplementation(record);
    vi.spyOn(console, "debug").mockImplementation(record);
    vi.spyOn(process.stderr, "write").mockImplementation(((chunk: unknown) => {
      lines.push(String(chunk));
      return true;
    }) as typeof process.stderr.write);
    vi.spyOn(process.stdout, "write").mockImplementation(((chunk: unknown) => {
      lines.push(String(chunk));
      return true;
    }) as typeof process.stdout.write);
    return lines;
  }

  const defaults: Record<string, string> = Object.fromEntries(LEAKY_HEADERS);

  it("redacts gateway credentials from defaultHeaders while the outgoing request keeps them", async () => {
    process.env.XAI_DEBUG = "1";
    const lines = captureStderr();
    const { fetch, captured } = mockFetch(() => jsonResponse({ data: [], object: "list" }));
    const client = new SpaceXSI({
      apiKey: "xai-CLIENT-SECRET-KEY",
      baseURL: "https://gw.example.com/v1",
      fetch,
      maxRetries: 0,
      defaultHeaders: defaults,
    });
    await client.files.list({ limit: 1 });
    const out = lines.join("\n");
    expect(out).toContain("curl -sS -X GET");
    expect(leaked(out, [...Object.values(defaults), "xai-CLIENT-SECRET-KEY"])).toEqual([]);
    expect(out).toContain("authorization: Bearer [REDACTED]");
    expect(out).toContain("accept: application/json");
    const sent = captured.requests[0]!;
    for (const [name, value] of LEAKY_HEADERS) {
      if (name.toLowerCase() === "set-cookie") continue; // fetch strips forbidden request headers
      expect(sent.headers.get(name), name).toBe(value);
    }
    expect(sent.headers.get("authorization")).toBe("Bearer xai-CLIENT-SECRET-KEY");
  });

  const shapes: Array<[string, (entries: Array<[string, string]>) => RequestHeaders]> = [
    ["Headers instance", (entries) => new Headers(entries)],
    ["plain record", (entries) => Object.fromEntries(entries)],
    ["tuple array", (entries) => entries],
  ];

  for (const [label, make] of shapes) {
    it(`redacts per-request headers given as a ${label}`, async () => {
      process.env.XAI_DEBUG = "1";
      const lines = captureStderr();
      const { fetch, captured } = mockFetch(() => jsonResponse(completedResponse));
      const client = new SpaceXSI({ apiKey: "xai-CLIENT-SECRET-KEY", fetch, maxRetries: 0 });
      const entries: Array<[string, string]> = [
        ["Ocp-Apim-Subscription-Key", "SHAPE-SECRET-1"],
        ["x-functions-key", "SHAPE-SECRET-2"],
        ["X-Vercel-Protection-Bypass", "SHAPE-SECRET-3"],
      ];
      await client.responses.create(createBody, { headers: make(entries) });
      const out = lines.join("\n");
      expect(out).toContain("curl -sS -X POST");
      expect(leaked(out, ["SHAPE-SECRET-1", "SHAPE-SECRET-2", "SHAPE-SECRET-3", "xai-CLIENT-SECRET-KEY"])).toEqual([]);
      expect(captured.requests[0]!.headers.get("x-functions-key")).toBe("SHAPE-SECRET-2");
    });
  }

  it("lets per-request headers override defaultHeaders without leaking either value", async () => {
    process.env.XAI_DEBUG = "1";
    const lines = captureStderr();
    const { fetch, captured } = mockFetch(() => jsonResponse(completedResponse));
    const client = new SpaceXSI({
      apiKey: "xai-CLIENT-SECRET-KEY",
      fetch,
      maxRetries: 0,
      defaultHeaders: { "x-functions-key": "DEFAULT-SECRET-1" },
    });
    await client.responses.create(createBody, { headers: { "X-Functions-Key": "OVERRIDE-SECRET-2" } });
    const out = lines.join("\n");
    expect(leaked(out, ["DEFAULT-SECRET-1", "OVERRIDE-SECRET-2"])).toEqual([]);
    expect(captured.requests[0]!.headers.get("x-functions-key")).toBe("OVERRIDE-SECRET-2");
  });

  it("redacts a caller supplied authorization header that replaces the API key", async () => {
    process.env.XAI_DEBUG = "1";
    const lines = captureStderr();
    const { fetch } = mockFetch(() => jsonResponse(completedResponse));
    const client = new SpaceXSI({
      apiKey: "xai-CLIENT-SECRET-KEY",
      fetch,
      maxRetries: 0,
      defaultHeaders: { Authorization: "Basic Q0FTQ0FERVMtU0VDUkVU" },
    });
    await client.responses.create(createBody);
    const out = lines.join("\n");
    expect(out).toContain("authorization: [REDACTED]");
    expect(out).not.toContain("Q0FTQ0FERVMtU0VDUkVU");
  });

  it("redacts gateway credentials on every retry attempt", async () => {
    process.env.XAI_DEBUG = "1";
    const lines = captureStderr();
    const { fetch, captured } = mockFetch((_req, n) =>
      n < 3
        ? jsonResponse({ error: "busy" }, { status: 503, headers: { "set-cookie": "resp=RESP-COOKIE-SECRET" } })
        : jsonResponse({ data: [], object: "list" }),
    );
    const client = new SpaceXSI({
      apiKey: "xai-CLIENT-SECRET-KEY",
      fetch,
      maxRetries: 3,
      defaultHeaders: { "x-functions-key": "RETRY-SECRET-1", "Ocp-Apim-Subscription-Key": "RETRY-SECRET-2" },
    });
    await client.files.list({ limit: 1 });
    const out = lines.join("\n");
    expect(captured.requests.length).toBe(3);
    expect(out.split("curl -sS").length - 1).toBe(3);
    expect(leaked(out, ["RETRY-SECRET-1", "RETRY-SECRET-2", "xai-CLIENT-SECRET-KEY", "RESP-COOKIE-SECRET"])).toEqual([]);
  });

  it("redacts gateway credentials on streaming and error responses", async () => {
    process.env.XAI_DEBUG = "1";
    const lines = captureStderr();
    const { fetch } = mockFetch(() =>
      jsonResponse(
        { error: { message: "nope", type: "invalid_request_error" } },
        { status: 400, headers: { "set-cookie": "resp=RESP-COOKIE-SECRET", "www-authenticate": "Bearer RESP-AUTH-SECRET" } },
      ),
    );
    const client = new SpaceXSI({
      apiKey: "xai-CLIENT-SECRET-KEY",
      fetch,
      maxRetries: 0,
      defaultHeaders: { "x-signature": "ERR-SIG-SECRET" },
    });
    await expect(client.responses.create(createBody)).rejects.toThrow();
    const out = lines.join("\n");
    expect(out).toContain("curl -sS");
    expect(leaked(out, ["ERR-SIG-SECRET", "RESP-COOKIE-SECRET", "RESP-AUTH-SECRET"])).toEqual([]);
  });

  it("redacts gateway credentials on multipart uploads", async () => {
    process.env.XAI_DEBUG = "1";
    const lines = captureStderr();
    const { fetch } = mockFetch(() =>
      jsonResponse({ id: "file_1", object: "file", bytes: 3, created_at: 1, filename: "a.txt", purpose: "assistants" }),
    );
    const client = new SpaceXSI({
      apiKey: "xai-CLIENT-SECRET-KEY",
      fetch,
      maxRetries: 0,
      defaultHeaders: { "X-Vercel-Protection-Bypass": "UPLOAD-SECRET-1" },
    });
    await client.files.upload({ file: new Blob(["abc"]), filename: "a.txt" });
    const out = lines.join("\n");
    expect(out).toContain("curl -sS");
    expect(out).not.toContain("UPLOAD-SECRET-1");
  });

  for (const value of [undefined, "", "0", "true", "TRUE", "yes", " 1", "1 "]) {
    it(`prints nothing when XAI_DEBUG is ${JSON.stringify(value)}`, async () => {
      if (value === undefined) delete process.env.XAI_DEBUG;
      else process.env.XAI_DEBUG = value;
      const lines = captureStderr();
      const { fetch } = mockFetch(() => jsonResponse(completedResponse));
      const client = new SpaceXSI({
        apiKey: "xai-CLIENT-SECRET-KEY",
        fetch,
        maxRetries: 0,
        defaultHeaders: { "x-functions-key": "OFF-SECRET-1" },
      });
      await client.responses.create(createBody);
      expect(lines.join("\n")).not.toContain("curl -sS");
      expect(lines.join("\n")).not.toContain("OFF-SECRET-1");
    });
  }
});
