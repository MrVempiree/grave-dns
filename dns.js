// grave-dns — pure DNS record parsing + grading logic.
// Analyses pasted records only. No network calls, no live lookups.

const LOOKUP_MECHANISMS = ["include", "a", "mx", "ptr", "exists", "redirect"];

function describeReceived(value) {
  if (value === null) return "null";
  if (Array.isArray(value)) return "an array";
  return typeof value; // "number", "boolean", "object", ...
}

/**
 * Shared input check for the five parsers. Returns the issue to report
 * when `record` cannot be analysed, or null when it is a non-empty string.
 * null / undefined / "" mean "not provided" and keep the "No X record"
 * issue; any other non-string (number, object, array, boolean) is an
 * "invalid input" issue — previously it was misreported as a missing
 * record, e.g. a numeric SPF value produced a critical "No SPF record".
 */
function inputProblem(record, missingIssue, label) {
  if (typeof record !== "string") {
    if (record === null || record === undefined) return missingIssue;
    return {
      severity: "high",
      title: `Invalid ${label} input`,
      detail: `Expected pasted ${label} record text, got ${describeReceived(record)}. The record was not analysed.`,
      fix: "Paste the record as text, or leave it blank when the domain publishes none.",
    };
  }
  if (!record.trim()) return missingIssue;
  return null;
}

export function parseSPF(record) {
  const issues = [];
  const result = { present: false, mechanisms: [], all: null, lookups: 0, issues };
  const problem = inputProblem(
    record,
    {
      severity: "critical",
      title: "No SPF record",
      detail: "The domain publishes no SPF record, so receivers cannot verify which servers may send mail for it.",
      fix: 'Publish a TXT record at the domain root, e.g. "v=spf1 include:_spf.example.com -all", listing every legitimate sender.',
    },
    "SPF",
  );
  if (problem) {
    issues.push(problem);
    return result;
  }
  const text = record.trim().replace(/^"|"$/g, "");
  const spfCount = (text.match(/v=spf1/gi) || []).length;
  if (spfCount > 1) {
    issues.push({
      severity: "high",
      title: "Multiple SPF records",
      detail: "More than one v=spf1 record was pasted. Receivers treat multiple SPF records as a permanent error (PermError).",
      fix: "Merge all senders into a single v=spf1 TXT record.",
    });
  }
  result.present = true;
  const parts = text.split(/\s+/).filter(Boolean);
  for (const part of parts) {
    if (/^v=spf1$/i.test(part)) continue;
    result.mechanisms.push(part);
    const lower = part.toLowerCase();
    const mech = lower.replace(/^[+\-~?]/, "").split(/[:=]/)[0];
    if (LOOKUP_MECHANISMS.includes(mech)) result.lookups += 1;
    if (mech === "all") {
      result.all = part[0] === "+" || part.length === 3 ? "+" : part[0];
      if (lower === "all" || lower === "+all") {
        issues.push({
          severity: "critical",
          title: "SPF +all allows anyone to send",
          detail: "+all tells receivers that every server on the internet is authorised to send mail for this domain. SPF gives no protection.",
          fix: "Replace +all with -all (hard fail) once all legitimate senders are listed.",
        });
      } else if (lower === "?all") {
        issues.push({
          severity: "medium",
          title: "SPF ?all is neutral",
          detail: "?all gives receivers no guidance, so spoofed mail is rarely penalised.",
          fix: "Move to ~all while testing, then -all for full enforcement.",
        });
      } else if (lower === "~all") {
        issues.push({
          severity: "low",
          title: "SPF ~all (softfail)",
          detail: "~all marks unauthorised senders as softfail. Acceptable during rollout, weaker than hard fail.",
          fix: "Switch to -all when you are confident every sender is listed.",
        });
      }
    }
    if (mech === "ptr") {
      issues.push({
        severity: "low",
        title: "SPF ptr mechanism is deprecated",
        detail: "The ptr mechanism is slow, unreliable and deprecated by RFC 7208.",
        fix: "Remove ptr and list senders with include, a or mx instead.",
      });
    }
  }
  if (result.all === null) {
    issues.push({
      severity: "medium",
      title: "SPF has no all mechanism",
      detail: "Without a final all mechanism the record defaults to ?all (neutral).",
      fix: "End the record with -all so unlisted senders fail.",
    });
  }
  if (result.lookups > 10) {
    issues.push({
      severity: "high",
      title: "SPF exceeds 10 DNS lookups",
      detail: `This record needs ${result.lookups} DNS lookups. RFC 7208 caps evaluation at 10; beyond that receivers return PermError and SPF fails open.`,
      fix: "Flatten includes or remove unused senders until lookups are 10 or fewer.",
    });
  } else if (result.lookups > 8) {
    issues.push({
      severity: "low",
      title: "SPF lookup count is close to the limit",
      detail: `This record needs ${result.lookups} of the 10 allowed DNS lookups. One more include could push it over.`,
      fix: "Trim unused mechanisms to leave headroom.",
    });
  }
  return result;
}

export function parseDMARC(record) {
  const issues = [];
  const result = { present: false, policy: null, pct: 100, rua: null, issues };
  const problem = inputProblem(
    record,
    {
      severity: "high",
      title: "No DMARC record",
      detail: "Without DMARC, receivers have no policy for mail that fails SPF/DKIM alignment, and you get no spoofing reports.",
      fix: 'Publish a TXT record at _dmarc, e.g. "v=DMARC1; p=none; rua=mailto:dmarc@example.com", then tighten the policy over time.',
    },
    "DMARC",
  );
  if (problem) {
    issues.push(problem);
    return result;
  }
  result.present = true;
  const tags = {};
  for (const pair of record.split(";")) {
    const [k, ...rest] = pair.split("=");
    if (k && rest.length) tags[k.trim().toLowerCase()] = rest.join("=").trim();
  }
  result.policy = (tags.p || "").toLowerCase() || null;
  if (tags.pct !== undefined) result.pct = Number.parseInt(tags.pct, 10);
  result.rua = tags.rua || null;
  if (result.policy === "none") {
    issues.push({
      severity: "medium",
      title: "DMARC policy is p=none (monitoring only)",
      detail: "p=none collects reports but tells receivers to take no action on spoofed mail.",
      fix: "After reviewing rua reports, move to p=quarantine, then p=reject.",
    });
  } else if (result.policy === "quarantine") {
    issues.push({
      severity: "low",
      title: "DMARC policy is p=quarantine",
      detail: "Failing mail is sent to spam/junk. Good enforcement, one step below reject.",
      fix: "Move to p=reject once reports show no legitimate mail is failing.",
    });
  } else if (result.policy !== "reject") {
    issues.push({
      severity: "high",
      title: "DMARC policy missing or invalid",
      detail: "The p tag is absent or not one of none/quarantine/reject, so the record may be ignored.",
      fix: "Set p=none to start monitoring, then progress to p=reject.",
    });
  }
  if (Number.isFinite(result.pct) && result.pct < 100 && result.policy && result.policy !== "none") {
    issues.push({
      severity: "low",
      title: `DMARC applies to only ${result.pct}% of mail`,
      detail: "pct below 100 leaves part of the mail stream outside the policy.",
      fix: "Raise pct to 100 once enforcement looks clean.",
    });
  }
  if (!result.rua) {
    issues.push({
      severity: "low",
      title: "No DMARC aggregate reporting (rua)",
      detail: "Without rua you receive no aggregate reports, so spoofing and misconfigurations stay invisible.",
      fix: "Add rua=mailto:dmarc@example.com to receive daily aggregate reports.",
    });
  }
  return result;
}

export function parseDKIM(record) {
  const issues = [];
  const result = { present: false, keyBits: null, keyType: null, testing: false, issues };
  const problem = inputProblem(
    record,
    {
      severity: "medium",
      title: "No DKIM record provided",
      detail: "No DKIM public key was pasted. Unsigned mail relies on SPF alone and fails DMARC alignment when forwarded.",
      fix: "Enable DKIM signing at your mail provider and publish the selector TXT record it gives you.",
    },
    "DKIM",
  );
  if (problem) {
    issues.push(problem);
    return result;
  }
  result.present = true;
  const tags = {};
  for (const pair of record.split(";")) {
    const [k, ...rest] = pair.split("=");
    if (k && rest.length) tags[k.trim().toLowerCase()] = rest.join("=").trim();
  }
  const key = (tags.p || "").replace(/\s+/g, "");
  if (!key) {
    issues.push({
      severity: "high",
      title: "DKIM key is empty or revoked",
      detail: "An empty p= value means the key is revoked; mail signed with this selector will fail verification.",
      fix: "Publish a fresh DKIM key pair and rotate the selector.",
    });
    return result;
  }
  // The k= tag says which algorithm the key is for (RFC 6376; default rsa).
  // Ed25519 keys are ~256-bit by design and ~88 base64 chars when published
  // — grading one by RSA length put it in the "512-bit" bucket and flagged
  // a perfectly good key as weak. Only RSA keys are length-graded.
  const keyType = (tags.k || "rsa").toLowerCase();
  result.keyType = keyType;
  if (keyType === "ed25519") {
    result.keyBits = null;
  } else if (keyType === "rsa") {
    // Rough RSA key-size estimate from base64 length (1024-bit ≈ 216 chars, 2048-bit ≈ 392 chars).
    const approxBytes = Math.floor((key.length * 3) / 4);
    result.keyBits = approxBytes >= 250 ? 2048 : approxBytes >= 120 ? 1024 : 512;
    if (result.keyBits < 2048) {
      issues.push({
        severity: result.keyBits <= 512 ? "high" : "medium",
        title: `DKIM key looks like ${result.keyBits}-bit RSA`,
        detail: "RSA keys below 2048-bit are considered weak and some receivers penalise them.",
        fix: "Rotate to a 2048-bit RSA DKIM key.",
      });
    }
  } else {
    result.keyBits = null;
    issues.push({
      severity: "medium",
      title: `Unrecognised DKIM key type (k=${tags.k})`,
      detail: "The k= tag is neither rsa nor ed25519, so the key cannot be graded; receivers may ignore the record.",
      fix: "Publish the key with k=rsa (2048-bit) or k=ed25519.",
    });
  }
  if ((tags.t || "").toLowerCase().includes("y")) {
    result.testing = true;
    issues.push({
      severity: "medium",
      title: "DKIM is in testing mode (t=y)",
      detail: "t=y tells receivers to treat verification failures leniently, weakening protection.",
      fix: "Remove t=y once signing is verified end to end.",
    });
  }
  return result;
}

export function parseCAA(record) {
  const issues = [];
  const result = { present: false, issuers: [], issues };
  const problem = inputProblem(
    record,
    {
      severity: "low",
      title: "No CAA record",
      detail: "Without CAA, any certificate authority may issue certificates for this domain.",
      fix: 'Add a CAA record restricting issuance, e.g. 0 issue "letsencrypt.org", plus iodef for violation reports.',
    },
    "CAA",
  );
  if (problem) {
    issues.push(problem);
    return result;
  }
  result.present = true;
  const matches = record.match(/issue(?:wild)?\s+"([^"]+)"/gi) || [];
  result.issuers = matches.map((m) => m.replace(/issue(?:wild)?\s+"/i, "").replace(/"$/, ""));
  if (result.issuers.length === 0) {
    issues.push({
      severity: "low",
      title: "CAA present but no issuer restriction found",
      detail: "The pasted CAA data contains no issue/issuewild tag, so issuance may still be unrestricted.",
      fix: 'Add an issue tag naming your CA, e.g. 0 issue "letsencrypt.org".',
    });
  }
  return result;
}

export function parseMX(record) {
  const issues = [];
  const result = { present: false, hosts: [], issues };
  const problem = inputProblem(
    record,
    {
      severity: "info",
      title: "No MX records provided",
      detail: "No MX data was pasted. If this domain never receives mail, that is fine — consider a null MX (0 .) to say so explicitly.",
      fix: "If the domain sends but never receives mail, publish a null MX record: 0 .",
    },
    "MX",
  );
  if (problem) {
    issues.push(problem);
    return result;
  }
  result.present = true;
  result.hosts = record
    .split(/[\n,]+/)
    .map((line) => line.trim().replace(/^\d+\s+/, "").replace(/\.$/, ""))
    .filter(Boolean);
  return result;
}

const DEDUCTIONS = { critical: 25, high: 15, medium: 8, low: 3, info: 0 };

export function gradeFor(score) {
  if (score >= 90) return "A";
  if (score >= 80) return "B";
  if (score >= 65) return "C";
  if (score >= 50) return "D";
  return "F";
}

export function analyze(records) {
  // analyze(null) used to throw (records.spf on null). A non-object is not
  // a set of missing records — report it as invalid input instead of
  // inventing "No SPF record" style findings. Score 0 / grade F here means
  // "no analysis could run", and the single issue says so.
  if (!records || typeof records !== "object" || Array.isArray(records)) {
    const sections = {
      spf: parseSPF(undefined),
      dmarc: parseDMARC(undefined),
      dkim: parseDKIM(undefined),
      caa: parseCAA(undefined),
      mx: parseMX(undefined),
    };
    for (const section of Object.values(sections)) section.issues.length = 0;
    return {
      sections,
      issues: [
        {
          record: "INPUT",
          severity: "high",
          title: "Invalid input",
          detail: `analyze() expects an object of pasted records, e.g. { spf, dmarc, dkim, caa, mx } — got ${describeReceived(records)}. No records were analysed.`,
          fix: "Pass an object mapping record names to pasted record strings.",
        },
      ],
      score: 0,
      grade: "F",
    };
  }
  const sections = {
    spf: parseSPF(records.spf),
    dmarc: parseDMARC(records.dmarc),
    dkim: parseDKIM(records.dkim),
    caa: parseCAA(records.caa),
    mx: parseMX(records.mx),
  };
  const issues = [];
  for (const [name, section] of Object.entries(sections)) {
    for (const issue of section.issues) issues.push({ record: name.toUpperCase(), ...issue });
  }
  const order = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
  issues.sort((a, b) => order[a.severity] - order[b.severity]);
  let score = 100;
  for (const issue of issues) score -= DEDUCTIONS[issue.severity] ?? 0;
  score = Math.max(0, score);
  return { sections, issues, score, grade: gradeFor(score) };
}
