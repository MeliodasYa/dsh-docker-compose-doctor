import path from "node:path";

const EXTS = new Set([".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".mts", ".cts", ".py", ".json", ".yml", ".yaml", ".toml", ".sql", ".proto", ".caddy", ".conf", ".tf"]);
const BASENAMES = new Set(["codeowners", "caddyfile"]);

export function isEligibleFile(filePath) {
  const norm = String(filePath || "").toLowerCase();
  const base = path.basename(norm);
  if (norm.endsWith(".d.ts") || norm.endsWith(".min.js") || base === "package-lock.json" || base === "last-scan.json") return false;
  return BASENAMES.has(base) || EXTS.has(path.extname(norm));
}

function codeLines(text, ext, base = "") {
  let src = String(text || "");
  const hashComment = ext === ".py" || ext === ".yml" || ext === ".yaml" || ext === ".toml" || ext === ".conf" || base === "codeowners" || base === "caddyfile";
  if (!hashComment) src = src.replace(/\/\*[\s\S]*?\*\//g, (m) => m.replace(/[^\n]/g, " "));
  return src.split(/\r?\n/).map((line) => (hashComment ? line.replace(/(^|\s)#.*$/, "$1") : line.replace(/(^|[^:"'\\])\/\/.*$/, "$1")));
}

export function scanText(rawText, fileLabel = "docker-compose.yml") {
  const ext = path.extname(String(fileLabel).toLowerCase());
  const rawLines = String(rawText || "").split(/\r?\n/);
  const lines = codeLines(rawText, ext);
  const full = lines.join("\n");
  const findings = [];
  const push = (ruleId, severity, i, col, message, fixHint) => {
    findings.push({ ruleId, severity, file: fileLabel, line: i + 1, column: Math.max(1, col + 1), snippet: String(rawLines[i] || "").trim().slice(0, 140), message, fixHint });
  };

  for (let i = 0; i < lines.length; i += 1) {
    const code = lines[i];
    if (!code.trim()) continue;
    if (/privileged\s*:\s*true|network_mode\s*:\s*["']?host["']?/.test(code)) {
      push("COMPOSE_PRIVILEGED_OR_HOST_NETWORK", "CRITICAL", i, 0,
        "privileged: true or network_mode: host collapses container isolation onto the host.",
        "Drop privileged mode and isolate services on user-defined bridge networks.");
    }
    if (/\/var\/run\/docker\.sock/.test(code)) {
      push("COMPOSE_DOCKER_SOCK_MOUNT", "CRITICAL", i, 0,
        "Mounting /var/run/docker.sock grants container processes root-equivalent host control.",
        "Remove docker.sock mounts or mediate read-only API calls via a scoped socket proxy.");
    }
    if (/-\s*["']?(?:5432|6379|27017|3306):\d+["']?/.test(code)) {
      push("COMPOSE_PUBLIC_DB_PORT_BIND", "HIGH", i, 0,
        "Publishing database/cache ports without '127.0.0.1:' binds them on all host interfaces (0.0.0.0).",
        "Prefix port mappings with '127.0.0.1:5432:5432' or keep them internal.");
    }
    if (/image\s*:\s*[^\s:]+:latest\b/.test(code)) {
      push("COMPOSE_UNPINNED_LATEST_IMAGE", "MEDIUM", i, 0,
        "Using ':latest' image tags creates non-reproducible deployments and surprise breakage.",
        "Pin an immutable semver tag or SHA256 digest.");
    }
    if (/^\s*services\s*:/.test(code) && (!/cap_drop/.test(full) || !/no-new-privileges/.test(full))) {
      push("COMPOSE_MISSING_CAP_DROP_OR_NO_NEW_PRIVS", "HIGH", i, 0,
        "Compose services omit cap_drop: [ALL] or security_opt: [no-new-privileges:true].",
        "Add cap_drop: [ALL], security_opt: [no-new-privileges:true], and read_only: true.");
    }
  }
  return findings;
}
