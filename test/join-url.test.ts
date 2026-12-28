import { describe, expect, it } from "vitest";
import { SpaceXSI } from "../src/index.js";
import { joinURL, withQuery } from "../src/http.js";
import { buildRealtimeURL } from "../src/realtime.js";
import { jsonResponse, mockFetch } from "./helpers.js";

const GW = "https://gw.example.com/v1";

describe("joinURL with a base query string or fragment", () => {
  it("keeps a gateway query string after the joined path", () => {
    expect(joinURL(GW + "?code=X&sig=Y", "/files")).toBe(GW + "/files?code=X&sig=Y");
  });

  it("handles Azure Functions and APIM style base URLs", () => {
    const base = GW + "?code=abc123&api-version=2025-01-01";
    expect(joinURL(base, "/chat/completions")).toBe(GW + "/chat/completions?code=abc123&api-version=2025-01-01");
    expect(joinURL(base, "/files")).toBe(GW + "/files?code=abc123&api-version=2025-01-01");
  });

  it("drops the slash between the base path and its query string", () => {
    expect(joinURL(GW + "/?code=X", "/files")).toBe(GW + "/files?code=X");
    expect(joinURL(GW + "///?code=X", "/files")).toBe(GW + "/files?code=X");
  });

  it("adds a missing leading slash on the path", () => {
    expect(joinURL(GW + "?code=X", "files")).toBe(GW + "/files?code=X");
  });

  it("keeps a base fragment after the joined path", () => {
    expect(joinURL(GW + "#section", "/files")).toBe(GW + "/files#section");
    expect(joinURL(GW + "/#section", "/files")).toBe(GW + "/files#section");
    expect(joinURL(GW + "?code=X#section", "/files")).toBe(GW + "/files?code=X#section");
  });

  it("does not treat a ? inside a fragment as a query", () => {
    expect(joinURL(GW + "#a?b=1", "/files")).toBe(GW + "/files#a?b=1");
  });

  it("merges a query string on the path with the base query, base first", () => {
    expect(joinURL(GW + "?code=X", "/files?limit=5")).toBe(GW + "/files?code=X&limit=5");
    expect(joinURL(GW, "/files?limit=5")).toBe(GW + "/files?limit=5");
    expect(joinURL(GW, "files?limit=5")).toBe(GW + "/files?limit=5");
  });

  it("keeps a fragment on the path", () => {
    expect(joinURL(GW, "/files#top")).toBe(GW + "/files#top");
    expect(joinURL(GW + "?code=X", "/files?limit=5#top")).toBe(GW + "/files?code=X&limit=5#top");
    expect(joinURL(GW + "#base", "/files#path")).toBe(GW + "/files#base");
  });

  it("does not add a bare ? for an empty query", () => {
    expect(joinURL(GW + "?", "/files")).toBe(GW + "/files");
    expect(joinURL(GW + "?#h", "/files")).toBe(GW + "/files#h");
  });

  it("preserves percent-encoding and duplicate or empty parameter values verbatim", () => {
    expect(joinURL(GW + "?code=a%2Fb%20c&x=&x=2&flag", "/files")).toBe(GW + "/files?code=a%2Fb%20c&x=&x=2&flag");
    expect(joinURL(GW + "?code=%3Ffiles", "/files")).toBe(GW + "/files?code=%3Ffiles");
  });

  it("keeps userinfo on the base untouched", () => {
    expect(joinURL("https://user:pw@gw.example.com/v1?code=X", "/files")).toBe(
      "https://user:pw@gw.example.com/v1/files?code=X",
    );
  });

  it("works for ws and wss base URLs", () => {
    expect(joinURL("wss://gw.example.com/v1?code=X", "/realtime")).toBe("wss://gw.example.com/v1/realtime?code=X");
    expect(joinURL("ws://localhost:8080/v1?code=X", "/realtime")).toBe("ws://localhost:8080/v1/realtime?code=X");
  });

  it("joins a base without a query or fragment exactly as before", () => {
    expect(joinURL(GW, "/files")).toBe(GW + "/files");
    expect(joinURL(GW + "/", "files")).toBe(GW + "/files");
    expect(joinURL(GW + "///", "/files")).toBe(GW + "/files");
    expect(joinURL("https://api.grok.com/v1", "/models")).toBe("https://api.grok.com/v1/models");
  });

  it("keeps relative and non-URL bases as plain concatenation", () => {
    expect(joinURL("/v1", "/files")).toBe("/v1/files");
    expect(joinURL("api.grok.com/v1", "/models")).toBe("api.grok.com/v1/models");
    expect(joinURL("/v1?code=X", "/files")).toBe("/v1/files?code=X");
  });
});

describe("withQuery after joinURL", () => {
  it("appends caller query parameters with a single ? and keeps base parameters", () => {
    const url = withQuery(joinURL(GW + "?code=X&api-version=2025-01", "/files"), { limit: 10, after: "abc" });
    expect(url).toBe(GW + "/files?code=X&api-version=2025-01&limit=10&after=abc");
    expect(url.split("?")).toHaveLength(2);
  });

  it("lets the caller query replace a base parameter with the same name", () => {
    const url = withQuery(joinURL(GW + "?api-version=2024-01&api-version=2024-06", "/files"), {
      "api-version": "2025-01",
    });
    expect(new URL(url).searchParams.getAll("api-version")).toEqual(["2025-01"]);
  });

  it("skips undefined caller values and keeps the base query", () => {
    expect(withQuery(joinURL(GW + "?code=X", "/files"), { limit: undefined })).toBe(GW + "/files?code=X");
  });

  it("keeps the base query when the caller passes no query", () => {
    expect(withQuery(joinURL(GW + "?code=X", "/files"), undefined)).toBe(GW + "/files?code=X");
  });
});

describe("realtime URL with a base query string", () => {
  it("keeps gateway parameters and adds realtime parameters", () => {
    expect(buildRealtimeURL(GW + "?code=X&api-version=2025-01", { model: "m" })).toBe(
      "wss://gw.example.com/v1/realtime?code=X&api-version=2025-01&model=m",
    );
  });

  it("keeps gateway parameters on ws and wss bases", () => {
    expect(buildRealtimeURL("wss://gw.example.com/v1/?code=X", {})).toBe("wss://gw.example.com/v1/realtime?code=X");
    expect(buildRealtimeURL("ws://localhost:8080/v1?code=X", { call_id: "c1" })).toBe(
      "ws://localhost:8080/v1/realtime?code=X&call_id=c1",
    );
    expect(buildRealtimeURL("http://localhost:8080/v1?code=X", {})).toBe("ws://localhost:8080/v1/realtime?code=X");
  });

  it("lets a realtime option replace a base parameter with the same name", () => {
    expect(buildRealtimeURL(GW + "?model=old", { model: "new" })).toBe("wss://gw.example.com/v1/realtime?model=new");
  });

  it("is unchanged for a base without a query", () => {
    expect(buildRealtimeURL("https://api.grok.com/v1")).toBe("wss://api.grok.com/v1/realtime");
  });
});

describe("client requests with a gateway baseURL query string", () => {
  const baseURL = GW + "?code=SECRET&api-version=2025-01";

  it("sends models.list() to the joined path with the base query intact", async () => {
    const { fetch, captured } = mockFetch(() => jsonResponse({ object: "list", data: [] }));
    const client = new SpaceXSI({ apiKey: "test-key", baseURL, fetch, maxRetries: 0 });
    await client.models.list();
    expect(captured.requests[0]?.url).toBe(GW + "/models?code=SECRET&api-version=2025-01");
  });

  it("keeps a trailing slash before the base query from the stored baseURL", async () => {
    const { fetch, captured } = mockFetch(() => jsonResponse({ object: "list", data: [] }));
    const client = new SpaceXSI({ apiKey: "test-key", baseURL: GW + "/?code=SECRET", fetch, maxRetries: 0 });
    await client.models.list();
    expect(captured.requests[0]?.url).toBe(GW + "/models?code=SECRET");
  });

  it("appends files.list() query parameters after the base query", async () => {
    const { fetch, captured } = mockFetch(() => jsonResponse({ object: "list", data: [] }));
    const client = new SpaceXSI({ apiKey: "test-key", baseURL, fetch, maxRetries: 0 });
    await client.files.list({ limit: 10 });
    const url = new URL(captured.requests[0]!.url);
    expect(url.origin + url.pathname).toBe(GW + "/files");
    expect(url.search.split("?")).toHaveLength(2);
    expect(url.searchParams.get("code")).toBe("SECRET");
    expect(url.searchParams.get("api-version")).toBe("2025-01");
    expect(url.searchParams.get("limit")).toBe("10");
  });

  it("sends a POST request to the joined path with the base query intact", async () => {
    const { fetch, captured } = mockFetch(() =>
      jsonResponse({ id: "resp_1", object: "response", created_at: 1, model: "grok-4.6", status: "completed", output: [] }),
    );
    const client = new SpaceXSI({ apiKey: "test-key", baseURL, fetch, maxRetries: 0 });
    await client.responses.create({ model: "grok-4.6", input: "hi" }).catch(() => undefined);
    expect(captured.requests.length).toBeGreaterThan(0);
    const url = new URL(captured.requests[0]!.url);
    expect(url.pathname).toBe("/v1/responses");
    expect(url.searchParams.get("code")).toBe("SECRET");
    expect(url.searchParams.get("api-version")).toBe("2025-01");
  });

  it("does not change requests for a baseURL without a query", async () => {
    const { fetch, captured } = mockFetch(() => jsonResponse({ object: "list", data: [] }));
    const client = new SpaceXSI({ apiKey: "test-key", baseURL: "https://api.grok.com/v1/", fetch, maxRetries: 0 });
    await client.models.list();
    expect(captured.requests[0]?.url).toBe("https://api.grok.com/v1/models");
  });
});

describe("more gateway baseURL request shapes", () => {
  const baseURL = GW + "?code=SECRET&api-version=2025-01";

  it("sends a multipart upload to the joined path", async () => {
    const { fetch, captured } = mockFetch(() =>
      jsonResponse({ id: "file_1", object: "file", bytes: 5, created_at: 1, filename: "a.txt", purpose: "assistants" }),
    );
    const client = new SpaceXSI({ apiKey: "test-key", baseURL, fetch, maxRetries: 0 });
    await client.files.upload({ file: new Blob(["hello"]), filename: "a.txt" }).catch(() => undefined);
    expect(captured.requests.length).toBeGreaterThan(0);
    const req = captured.requests[0]!;
    expect(req.method).toBe("POST");
    const url = new URL(req.url);
    expect(url.pathname).toBe("/v1/files");
    expect(url.searchParams.get("code")).toBe("SECRET");
    expect(url.searchParams.get("api-version")).toBe("2025-01");
  });

  it("keeps the base query on paginated list requests", async () => {
    const { fetch, captured } = mockFetch(() => jsonResponse({ object: "list", data: [], has_more: false }));
    const client = new SpaceXSI({ apiKey: "test-key", baseURL, fetch, maxRetries: 0 });
    await client.batches.list({ limit: 3 }).catch(() => undefined);
    expect(captured.requests.length).toBeGreaterThan(0);
    const url = new URL(captured.requests[0]!.url);
    expect(url.pathname).toBe("/v1/batches");
    expect(url.searchParams.get("code")).toBe("SECRET");
    expect(url.searchParams.get("limit")).toBe("3");
    expect(url.href.split("?")).toHaveLength(2);
  });

  it("keeps a base fragment out of the request path", async () => {
    const { fetch, captured } = mockFetch(() => jsonResponse({ object: "list", data: [] }));
    const client = new SpaceXSI({ apiKey: "test-key", baseURL: GW + "#frag", fetch, maxRetries: 0 });
    await client.models.list();
    expect(new URL(captured.requests[0]!.url).pathname).toBe("/v1/models");
  });

  it("retries keep the joined URL", async () => {
    let n = 0;
    const { fetch, captured } = mockFetch(() => {
      n += 1;
      return n === 1 ? jsonResponse({ error: "slow" }, { status: 429 }) : jsonResponse({ object: "list", data: [] });
    });
    const client = new SpaceXSI({ apiKey: "test-key", baseURL, fetch, maxRetries: 1 });
    await client.models.list();
    expect(captured.requests.length).toBe(2);
    for (const req of captured.requests) expect(req.url).toBe(GW + "/models?code=SECRET&api-version=2025-01");
  });
});
