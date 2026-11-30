import { test } from "node:test";
import assert from "node:assert/strict";
import { parseSPF, parseDMARC, parseDKIM, parseCAA, parseMX, analyze, gradeFor } from "../dns.js";

test("SPF +all is flagged critical", () => {
  const r = parseSPF("v=spf1 +all");
  assert.equal(r.all, "+");
  assert.ok(r.issues.some((i) => i.severity === "critical" && /\+all/.test(i.title)));
});

test("SPF bare all is treated as +all", () => {
  const r = parseSPF("v=spf1 all");
  assert.ok(r.issues.some((i) => i.severity === "critical"));
});

test("SPF -all with one include is clean", () => {
  const r = parseSPF("v=spf1 include:_spf.google.com -all");
  assert.equal(r.all, "-");
  assert.equal(r.lookups, 1);
  assert.equal(r.issues.length, 0);
});

test("SPF lookup counting flags more than 10 lookups", () => {
  const includes = Array.from({ length: 11 }, (_, i) => `include:_spf${i}.example.com`).join(" ");
  const r = parseSPF(`v=spf1 ${includes} -all`);
  assert.equal(r.lookups, 11);
  assert.ok(r.issues.some((i) => i.severity === "high" && /10 DNS lookups/.test(i.title)));
});

test("SPF missing record is critical", () => {
  const r = parseSPF("");
  assert.equal(r.present, false);
  assert.ok(r.issues.some((i) => i.severity === "critical"));
});

test("SPF ~all is a low-severity note", () => {
  const r = parseSPF("v=spf1 mx ~all");
  assert.ok(r.issues.some((i) => i.severity === "low" && /softfail/.test(i.title)));
});

test("DMARC p=none is medium, p=reject with rua is clean", () => {
  const none = parseDMARC("v=DMARC1; p=none; rua=mailto:dmarc@example.com");
  assert.equal(none.policy, "none");
  assert.ok(none.issues.some((i) => i.severity === "medium"));
  const reject = parseDMARC("v=DMARC1; p=reject; rua=mailto:dmarc@example.com; pct=100");
  assert.equal(reject.policy, "reject");
  assert.equal(reject.issues.length, 0);
});

test("DMARC missing record is high severity", () => {
  const r = parseDMARC("");
  assert.equal(r.present, false);
  assert.ok(r.issues.some((i) => i.severity === "high"));
});

test("DMARC without rua is flagged", () => {
  const r = parseDMARC("v=DMARC1; p=reject");
  assert.ok(r.issues.some((i) => /rua/.test(i.title)));
});

test("DKIM 2048-bit key passes, short key is flagged", () => {
  const strong = "v=DKIM1; k=rsa; p=" + "A".repeat(392);
  const r1 = parseDKIM(strong);
  assert.equal(r1.keyBits, 2048);
  assert.equal(r1.issues.length, 0);
  const weak = "v=DKIM1; k=rsa; p=" + "A".repeat(216);
  const r2 = parseDKIM(weak);
  assert.equal(r2.keyBits, 1024);
  assert.ok(r2.issues.some((i) => /1024-bit/.test(i.title)));
});

test("DKIM empty p= is revoked/high", () => {
  const r = parseDKIM("v=DKIM1; k=rsa; p=");
  assert.ok(r.issues.some((i) => i.severity === "high"));
});

test("CAA presence and issuers parsed", () => {
  const r = parseCAA('0 issue "letsencrypt.org"');
  assert.equal(r.present, true);
  assert.deepEqual(r.issuers, ["letsencrypt.org"]);
  const missing = parseCAA("");
  assert.ok(missing.issues.some((i) => i.severity === "low"));
});

test("MX hosts parsed with priorities stripped", () => {
  const r = parseMX("10 mail.example.com.\n20 mail2.example.com.");
  assert.deepEqual(r.hosts, ["mail.example.com", "mail2.example.com"]);
});

test("analyze: strong records earn an A", () => {
  const out = analyze({
    spf: "v=spf1 include:_spf.google.com -all",
    dmarc: "v=DMARC1; p=reject; rua=mailto:dmarc@example.com",
    dkim: "v=DKIM1; k=rsa; p=" + "A".repeat(392),
    caa: '0 issue "letsencrypt.org"',
    mx: "10 mail.example.com.",
  });
  assert.equal(out.grade, "A");
  assert.equal(out.issues.length, 0);
});

test("analyze: empty records earn an F with sorted issues", () => {
  const out = analyze({ spf: "", dmarc: "", dkim: "", caa: "", mx: "" });
  assert.equal(out.grade, "F");
  assert.equal(out.issues[0].severity, "critical");
  assert.ok(out.issues.length >= 5);
});

test("gradeFor boundaries", () => {
  assert.equal(gradeFor(100), "A");
  assert.equal(gradeFor(90), "A");
  assert.equal(gradeFor(89), "B");
  assert.equal(gradeFor(65), "C");
  assert.equal(gradeFor(50), "D");
  assert.equal(gradeFor(49), "F");
});

test("non-string input no longer throws in any parser", () => {
  // Regression: every parser used to call record.trim() unguarded, so a
  // number, object, array or null threw TypeError. Non-strings are now
  // treated the same as a missing record.
  const parsers = [parseSPF, parseDMARC, parseDKIM, parseCAA, parseMX];
  for (const parse of parsers) {
    for (const bad of [123, {}, [], null, undefined, true]) {
      const r = parse(bad);
      assert.equal(r.present, false, `${parse.name}(${String(bad)})`);
      assert.ok(r.issues.length >= 1, `${parse.name} reports the missing record`);
    }
  }
});

test("analyze tolerates non-string record values", () => {
  const out = analyze({ spf: 42, dmarc: null, dkim: {}, caa: [], mx: 0 });
  assert.equal(out.grade, "F");
  assert.ok(out.issues.length >= 5);
});
