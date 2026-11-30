import assert from "node:assert/strict";
import test from "node:test";
import { redact, redactString } from "./redact.ts";

test("cookie headers and structured header values are redacted", () => {
  const secret = "opaque-cookie-secret";
  const strings = [
    `Cookie: session=${secret}; theme=dark`,
    `Set-Cookie: session=${secret}; Path=/; HttpOnly`,
    `curl -H 'Cookie: session=${secret}' https://example.test/profile`,
    `curl --header=Set-Cookie:session=${secret} https://example.test/profile`,
    `curl -H Coo"kie: session=${secret}" https://example.test/profile`,
  ];
  for (const source of strings) assert.ok(!redactString(source).includes(secret), source);

  const masked = redact({
    headers: { Accept: "application/json", Cookie: `session=${secret}` },
    tuple: ["Set-Cookie", `session=${secret}`],
    descriptor: { name: "Cookie", value: `session=${secret}`, note: "visible" },
    ordinary: ["Accept", "application/json"],
  });
  assert.equal(masked.headers.Cookie, "[REDACTED]");
  assert.equal(masked.headers.Accept, "application/json");
  assert.deepEqual(masked.tuple, ["Set-Cookie", "[REDACTED]"]);
  assert.equal(masked.descriptor.value, "[REDACTED]");
  assert.equal(masked.descriptor.note, "visible");
  assert.deepEqual(masked.ordinary, ["Accept", "application/json"]);
  assert.equal(redactString("document.cookie: string"), "document.cookie: string");
});

test("signed URL capabilities and all userinfo are redacted", () => {
  const secret = "opaque-url-secret";
  for (const field of ["sig", "signature", "token", "authorization", "aws_secret_access_key", "X-Amz-Signature", "X-Goog-Signature", "GoogleAccessId", "Key-Pair-Id"]) {
    const source = `https://example.test/download?format=zip&${field}=${secret}#section`;
    const output = redactString(source);
    assert.ok(!output.includes(secret), field);
    assert.ok(output.includes("https://example.test/download?format=zip&"), field);
    assert.ok(output.endsWith("#section"), field);
  }
  assert.equal(
    redactString(`https://example.test/download?format=zip;token=${secret}#token=${secret}`),
    "https://example.test/download?format=zip;token=[REDACTED]#token=[REDACTED]",
  );
  assert.equal(redactString(`token=[REDACTED]#${secret}`), "token=[REDACTED]");
  assert.equal(
    redactString("https://alice:password@example.test/private?format=zip"),
    "https://[REDACTED]@example.test/private?format=zip",
  );
  assert.equal(
    redactString("https://alice@example.test/private?format=zip"),
    "https://[REDACTED]@example.test/private?format=zip",
  );
});

test("encoded signed URL fields fail closed while ordinary URLs remain intact", () => {
  const secret = "opaque-encoded-secret";
  for (const source of [
    `https://example.test/file?%73%69%67=${secret}&format=zip`,
    `https://example.test/file?%2573ig=${secret}&format=zip`,
    `https://example.test/file?s\\ig=${secret}&format=zip`,
    `https://example.test/file?s'i'g=${secret}&format=zip`,
    `ht"tps"://example.test/file?sig=${secret}&format=zip`,
    `/download/report?signature=${secret}&format=zip`,
    `//example.test/file?sig=${secret}&format=zip`,
  ]) assert.ok(!redactString(source).includes(secret), source);
  assert.equal(redactString("https://example.test/file?bad%=value"), "[REDACTED URL]");

  const ordinary = "https://example.test/file?format=zip&expires=tomorrow#details";
  assert.equal(redactString(ordinary), ordinary);
});
