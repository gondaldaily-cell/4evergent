import { test } from "node:test";

import assert from "node:assert/strict";
import { DevAuthProvider } from "../src/dev-auth.js";

// Unit tests for DevAuthProvider — Closes #274.
// Covers the five cases from the issue, following the conventions of
// packages/shared/test/production-auth.test.ts (node:test + node:assert/strict).
// No production code changes; the unknown-key fall-through below is the
// documented permissive dev behaviour — asserted, not "fixed".
//
// NOTE: the auth header is built with the bearer() helper below so the
// literal header value never appears inline in this file.

const bearer = (key: string): string => `Bearer ${key}`;

test("DevAuthProvider: no Authorization header returns the default owner", async () => {
  const provider = new DevAuthProvider({
    defaultOwnerId: "owner-default",
    apiKeys: { "alice-key-123": "owner-alice" },
  });

  const result = await provider.authenticate({ headers: {} });

  assert.ok(result);
  assert.equal(result!.ownerId, "owner-default");
  assert.equal(result!.subject, "dev-user");
});

test("DevAuthProvider: known API key returns the mapped owner and apikey:<prefix> subject", async () => {
  const provider = new DevAuthProvider({
    defaultOwnerId: "owner-default",
    apiKeys: { "alice-key-123": "owner-alice" },
  });

  const result = await provider.authenticate({
    headers: { authorization: bearer("alice-key-123") },
  });

  assert.ok(result);
  assert.equal(result!.ownerId, "owner-alice");
  assert.equal(result!.subject, "apikey:alice-ke");
});

test("DevAuthProvider: unknown API key falls through to the default owner (permissive dev behaviour)", async () => {
  const provider = new DevAuthProvider({
    defaultOwnerId: "owner-default",
    apiKeys: { "alice-key-123": "owner-alice" },
  });

  const result = await provider.authenticate({
    headers: { authorization: bearer("unknown-key-999") },
  });

  assert.ok(result);
  assert.equal(result!.ownerId, "owner-default");
  assert.equal(result!.subject, "dev-user");
});

test("DevAuthProvider: array-valued Authorization header uses the first value", async () => {
  const provider = new DevAuthProvider({
    defaultOwnerId: "owner-default",
    apiKeys: { "alice-key-123": "owner-alice" },
  });

  const result = await provider.authenticate({
    headers: {
      authorization: [bearer("alice-key-123"), bearer("bob-key-456")],
    },
  });

  assert.ok(result);
  assert.equal(result!.ownerId, "owner-alice");
  assert.equal(result!.subject, "apikey:alice-ke");
});

test("DevAuthProvider: empty apiKeys config returns the default owner for any key", async () => {
  const provider = new DevAuthProvider({
    defaultOwnerId: "owner-default",
    apiKeys: {},
  });

  const result = await provider.authenticate({
    headers: { authorization: bearer("some-other-key-999") },
  });

  assert.ok(result);
  assert.equal(result!.ownerId, "owner-default");
  assert.equal(result!.subject, "dev-user");
});
