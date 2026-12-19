import assert from "node:assert/strict";
import test from "node:test";
import { apply as applyPlugin } from "../index.mjs";
import { generate } from "../server/generator.mjs";
import { scanText } from "../server/scanner.mjs";

test("scanner catches all 5 Docker Compose security flaws", () => {
  const dirty = [
    "services:",
    "  app:",
    "    image: node:latest",
    "    privileged: true",
    "    volumes:",
    "      - /var/run/docker.sock:/var/run/docker.sock",
    "    ports:",
    "      - '5432:5432'",
  ].join("\n");
  const rules = new Set(scanText(dirty, "docker-compose.yml").map((f) => f.ruleId));
  assert.equal(rules.size, 5);
  assert.equal(scanText(generate().code, "ok.yml").length, 0);
});

test("generator rejects :latest and emits sandboxed compose block", () => {
  assert.equal(generate({ input: "image=node:latest" }).ok, false);
  const res = generate({ input: "service=web image=node:22.12-alpine port=8080 memLimit=256m" });
  assert.equal(res.ok, true);
  assert.equal(res.code.includes("cap_drop:"), true);
  assert.equal(res.code.includes("127.0.0.1:8080:8080"), true);
});

test("Cordis plugin owner gate works", async () => {
  const routes = []; const tools = new Map();
  applyPlugin({
    inject: (deps, fn) => {
      if (deps.includes("tools")) fn({ tools: { register: (t) => tools.set(t.name, t) } });
      if (deps.includes("webServer")) fn({ connection: { ownerId: "u1" }, webServer: { register: (r) => routes.push(r) } });
    },
  });
  let status = 0;
  const resMock = { headersSent: false, writeHead: (s) => { status = s; }, end: () => {} };
  await routes[0].handler({ method: "GET", url: "/dsh-docker-compose-doctor/api/state", headers: {} }, resMock, { principal: { kind: "guest" } });
  assert.equal(status, 403);
  await routes[0].handler({ method: "GET", url: "/dsh-docker-compose-doctor/api/state", headers: {} }, resMock, { principal: { kind: "owner" } });
  assert.equal(status, 200);
  assert.equal(tools.size, 2);
});
