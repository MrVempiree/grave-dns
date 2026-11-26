import { analyze } from "./dns.js";

const VERDICTS = {
  A: "Fortress-grade posture. Keep monitoring DMARC reports.",
  B: "Strong posture with small gaps to close.",
  C: "Workable, but spoofing protection has real holes.",
  D: "Weak posture — spoofed mail will likely get through.",
  F: "Critical gaps. Fix the red items first.",
};

function el(id) {
  return document.getElementById(id);
}

function render() {
  const records = {
    spf: el("spf").value,
    dmarc: el("dmarc").value,
    dkim: el("dkim").value,
    caa: el("caa").value,
    mx: el("mx").value,
  };
  const { issues, score, grade } = analyze(records);

  el("results").hidden = false;
  const gradeEl = el("grade");
  gradeEl.textContent = grade;
  gradeEl.className = "grade " + grade.toLowerCase();
  el("score").textContent = `Score: ${score}/100`;
  el("verdict").textContent = VERDICTS[grade];

  const container = el("issues");
  container.replaceChildren();
  if (issues.length === 0) {
    const div = document.createElement("div");
    div.className = "clean";
    div.textContent = "No issues found. Every record passed the checks.";
    container.appendChild(div);
    return;
  }
  for (const issue of issues) {
    const card = document.createElement("article");
    card.className = `issue ${issue.severity}`;

    const meta = document.createElement("div");
    meta.className = "meta";
    meta.textContent = `${issue.record} · ${issue.severity}`;

    const title = document.createElement("h3");
    title.textContent = issue.title;

    const detail = document.createElement("p");
    detail.textContent = issue.detail;

    const fix = document.createElement("p");
    fix.className = "fix";
    const strong = document.createElement("strong");
    strong.textContent = "Fix: ";
    fix.append(strong, document.createTextNode(issue.fix));

    card.append(meta, title, detail, fix);
    container.appendChild(card);
  }
}

el("analyse").addEventListener("click", render);
render();
