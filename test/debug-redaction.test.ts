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

describe("XAI_DEBUG curl URL query redaction (issue #46 follow-up)", () => {
  const printedUrl = (curl: string): string => curl.split("\n")[0] ?? "";

  const sensitive: Array<[string, string]> = [
    ["sig", "SIG-Q-1"],
    ["Signature", "SIG-Q-2"],
    ["X-Amz-Signature", "SIG-Q-3"],
    ["X-Amz-Credential", "CRED-Q-4"],
    ["X-Amz-Security-Token", "TOK-Q-5"],
    ["code", "CODE-Q-6"],
    ["CODE", "CODE-Q-7"],
    ["x-vercel-set-bypass-cookie", "BYPASS-Q-8"],
    ["bypass", "BYPASS-Q-9"],
    ["x-vercel-protection-bypass", "BYPASS-Q-10"],
    ["subscription-key", "SUB-Q-11"],
    ["api_key", "KEY-Q-12"],
    ["access_token", "TOK-Q-13"],
    ["client_secret", "SEC-Q-14"],
    ["sig_v4", "SIG-Q-15"],
    ["oauth.sig", "SIG-Q-16"],
    ["sig-x", "SIG-Q-17"],
    ["function-code", "CODE-Q-18"],
    ["code_verifier", "CODE-Q-19"],
  ];

  for (const [name, value] of sensitive) {
    it(`redacts credential query parameter ${name}`, () => {
      const curl = formatCurl("GET", `https://gw.example.com/v1/files?${name}=${value}&limit=5`, new Headers());
      expect(curl).not.toContain(value);
      expect(printedUrl(curl)).toContain("limit=5");
      expect(printedUrl(curl)).toContain("%5BREDACTED%5D");
    });
  }

  const benign: Array<[string, string]> = [
    ["model", "grok-4.6"],
    ["limit", "25"],
    ["page", "3"],
    ["cursor", "cur_abc"],
    ["include", "usage"],
    ["unicode", "yes"],
    ["encode", "utf8"],
    ["decode", "true"],
    ["design", "compact"],
    ["assign", "auto"],
    ["signal", "on"],
    ["sort_by", "created_at"],
    ["order", "desc"],
  ];

  for (const [name, value] of benign) {
    it(`keeps benign query parameter ${name} visible`, () => {
      const curl = formatCurl("GET", `https://gw.example.com/v1/files?${name}=${value}`, new Headers());
      expect(printedUrl(curl)).toContain(`${name}=${value}`);
      expect(curl).not.toContain("REDACTED");
    });
  }

  it("redacts every duplicate of a credential query parameter", () => {
    const curl = formatCurl(
      "GET",
      "https://gw.example.com/v1/files?sig=DUP-SIG-1&sig=DUP-SIG-2&code=DUP-CODE-1&sig=DUP-SIG-3&limit=2",
      new Headers(),
    );
    for (const secret of ["DUP-SIG-1", "DUP-SIG-2", "DUP-SIG-3", "DUP-CODE-1"]) {
      expect(curl).not.toContain(secret);
    }
    expect(printedUrl(curl)).toContain("limit=2");
  });

  it("does not skip a credential parameter that follows duplicated benign parameters", () => {
    const curl = formatCurl(
      "GET",
      "https://gw.example.com/v1/files?tag=a&tag=b&tag=c&code=AFTER-DUP-CODE&sig=AFTER-DUP-SIG",
      new Headers(),
    );
    expect(curl).not.toContain("AFTER-DUP-CODE");
    expect(curl).not.toContain("AFTER-DUP-SIG");
    expect(printedUrl(curl)).toContain("tag=a&tag=b&tag=c");
  });

  it("redacts URL-encoded credential values and percent-encoded parameter names", () => {
    const encodedValue = formatCurl(
      "GET",
      "https://gw.example.com/v1/files?sig=ENC%2FSIG%3DSECRET%26x&code=C%20ODE-SECRET",
      new Headers(),
    );
    expect(encodedValue).not.toContain("ENC%2FSIG");
    expect(encodedValue).not.toContain("SECRET");
    expect(encodedValue).not.toContain("ODE-SECRET");

    const encodedName = formatCurl("GET", "https://gw.example.com/v1/files?%73ig=ENCNAME-SIG&%63ode=ENCNAME-CODE", new Headers());
    expect(encodedName).not.toContain("ENCNAME-SIG");
    expect(encodedName).not.toContain("ENCNAME-CODE");
  });

  it("redacts credential query parameters case-insensitively alongside mixed benign ones", () => {
    const curl = formatCurl(
      "GET",
      "https://gw.example.com/v1/files?Model=grok-4.6&SIG=MIX-SIG&X-Amz-Credential=MIX-CRED&design=compact&Code=MIX-CODE&BYPASS=MIX-BYPASS",
      new Headers(),
    );
    for (const secret of ["MIX-SIG", "MIX-CRED", "MIX-CODE", "MIX-BYPASS"]) {
      expect(curl).not.toContain(secret);
    }
    expect(printedUrl(curl)).toContain("Model=grok-4.6");
    expect(printedUrl(curl)).toContain("design=compact");
  });

  it("still redacts URL userinfo and leaves unparsable URLs unchanged", () => {
    const userinfo = ["fixture-user", "fixture-password"].join(":");
    const curl = formatCurl("GET", `https://${userinfo}@gw.example.com/v1/files?sig=USERINFO-SIG`, new Headers());
    expect(curl).not.toContain("fixture-password");
    expect(curl).not.toContain("USERINFO-SIG");
    expect(formatCurl("GET", "not a url", new Headers())).toContain("'not a url'");
  });

  it("does not mutate the URL string passed in", () => {
    const url = "https://gw.example.com/v1/files?sig=IMMUT-SIG&limit=1";
    const copy = `${url}`;
    formatCurl("GET", url, new Headers());
    expect(url).toBe(copy);
  });
});

describe("XAI_DEBUG=1 query redaction on real requests (issue #46 follow-up)", () => {
  const prev = process.env.XAI_DEBUG;

  afterEach(() => {
    vi.restoreAllMocks();
    if (prev === undefined) delete process.env.XAI_DEBUG;
    else process.env.XAI_DEBUG = prev;
  });

  it("redacts credential query parameters from baseURL while the outgoing request keeps them", async () => {
    process.env.XAI_DEBUG = "1";
    const lines: Array<string> = [];
    vi.spyOn(console, "error").mockImplementation((msg: unknown) => {
      lines.push(String(msg));
    });
    const { fetch, captured } = mockFetch(() => jsonResponse({ data: [], object: "list" }));
    const client = new SpaceXSI({
      apiKey: "xai-CLIENT-SECRET-KEY",
      baseURL:
        "https://gw.example.com/v1?sig=BASE-SIG&Signature=BASE-SIGNATURE&X-Amz-Signature=BASE-AMZSIG&X-Amz-Credential=BASE-CRED&code=BASE-CODE&x-vercel-protection-bypass=BASE-BYPASS&design=compact",
      fetch,
      maxRetries: 0,
      defaultHeaders: { "x-functions-key": "BASE-FUNCTIONS" },
    });
    await client.files.list({ limit: 7 });
    const out = lines.join("\n");
    expect(out).toContain("curl -sS -X GET");
    for (const secret of [
      "BASE-SIG",
      "BASE-SIGNATURE",
      "BASE-AMZSIG",
      "BASE-CRED",
      "BASE-CODE",
      "BASE-BYPASS",
      "BASE-FUNCTIONS",
      "xai-CLIENT-SECRET-KEY",
    ]) {
      expect(out, secret).not.toContain(secret);
    }
    expect(out).toContain("design=compact");
    expect(out).toContain("limit=7");

    const sent = new URL(captured.requests[0]!.url);
    expect(sent.searchParams.get("sig")).toBe("BASE-SIG");
    expect(sent.searchParams.get("Signature")).toBe("BASE-SIGNATURE");
    expect(sent.searchParams.get("X-Amz-Signature")).toBe("BASE-AMZSIG");
    expect(sent.searchParams.get("X-Amz-Credential")).toBe("BASE-CRED");
    expect(sent.searchParams.get("code")).toBe("BASE-CODE");
    expect(sent.searchParams.get("x-vercel-protection-bypass")).toBe("BASE-BYPASS");
    expect(sent.searchParams.get("design")).toMatch(/^compact/);
    expect(sent.searchParams.get("limit")).toBe("7");
    expect(captured.requests[0]!.headers.get("x-functions-key")).toBe("BASE-FUNCTIONS");
  });
});
