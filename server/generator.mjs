function parseKv(input) {
  const out = {};
  for (const part of String(input || "").trim().split(/\s+/)) {
    const idx = part.indexOf("=");
    if (idx > 0) out[part.slice(0, idx).trim()] = part.slice(idx + 1).trim();
  }
  return out;
}

export function generate({ input = "service=api image=node:22.12-alpine port=3000 memLimit=512m" } = {}) {
  const kv = parseKv(input);
  const service = kv.service || "api";
  const image = kv.image || "node:22.12-alpine";
  const port = Number(kv.port || 3000);
  const memLimit = kv.memLimit || "512m";
  if (!/^[a-z0-9_-]+$/.test(service) || image.endsWith(":latest") || !Number.isInteger(port) || port < 1 || port > 65535) {
    return { ok: false, error: "Invalid service, :latest image disallowed, or invalid port." };
  }
  const yml = [
    "services:",
    "  " + service + ":",
    "    image: " + image,
    "    read_only: true",
    "    cap_drop:",
    "      - ALL",
    "    security_opt:",
    "      - no-new-privileges:true",
    "    ports:",
    "      - \"127.0.0.1:" + port + ":" + port + "\"",
    "    mem_limit: " + memLimit,
    "    restart: unless-stopped",
  ].join("\n") + "\n";
  return { ok: true, service, image, port, memLimit, code: yml };
}
