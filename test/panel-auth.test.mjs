// 面板鉴权：Host / Origin / JSON / 能力令牌 四道闸，以及密文落盘
import { test, before, after } from "node:test"
import assert from "node:assert/strict"
import { mkdtempSync, readFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"

const home = mkdtempSync(join(tmpdir(), "costrict-panel-"))
process.env.MAGPIE_COSTRICT_HOME = home
process.env.COSTRICT_POOL_PANEL_PORT = "18761"

const { CoStrictPlugin } = await import("../index.mjs")
const pool = await import("../pool.mjs")

let port = 0
let token = ""

before(async () => {
  const plugin = await CoStrictPlugin()
  assert.equal(typeof plugin.auth.usage, "function")
  // 面板随插件启动；等它就绪
  const panel = await import("../panel.mjs")
  const info = await panel.startPanel()
  assert.ok(info?.port, "面板应启动")
  port = info.port
  const html = await fetch("http://127.0.0.1:" + port + "/").then((r) => r.text())
  token = /name="panel-token" content="([0-9a-f]+)"/.exec(html)?.[1] || ""
  assert.ok(token.length >= 32, "页面应注入能力令牌")
})

after(() => {
  // 让进程干净退出
  setTimeout(() => process.exit(0), 100).unref?.()
})

test("Host 头不是本机地址 → 403（防 DNS 重绑定）", async () => {
  // fetch 禁止改 Host，用 node:http 发原始请求
  const { request } = await import("node:http")
  const status = await new Promise((resolve, reject) => {
    const req = request({
      host: "127.0.0.1", port, path: "/api/state", method: "GET",
      headers: { host: "evil.example.com" },
    }, (res) => { res.resume(); resolve(res.statusCode) })
    req.on("error", reject)
    req.end()
  })
  assert.equal(status, 403)
})

test("跨源 Origin → 403（防 CSRF）", async () => {
  const r = await fetch("http://127.0.0.1:" + port + "/api/state", {
    headers: { origin: "https://evil.example.com" },
  })
  assert.equal(r.status, 403)
})

test("Origin: null（沙箱 iframe）→ 放行", async () => {
  const r = await fetch("http://127.0.0.1:" + port + "/api/state", { headers: { origin: "null" } })
  assert.equal(r.status, 200)
})

test("写操作缺 JSON Content-Type → 403（挡简单请求）", async () => {
  const r = await fetch("http://127.0.0.1:" + port + "/api/note", {
    method: "POST",
    headers: { "content-type": "text/plain", "x-panel-token": token },
    body: '{"uid":"x","note":"y"}',
  })
  assert.equal(r.status, 403)
})

test("写操作缺能力令牌 → 403", async () => {
  const r = await fetch("http://127.0.0.1:" + port + "/api/note", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: '{"uid":"x","note":"y"}',
  })
  assert.equal(r.status, 403)
})

test("四道闸齐全 → 放行", async () => {
  pool.savePool({ accounts: [{ uid: "u1", name: "n", primary: true, access_token: "a", refresh_token: "r" }] })
  const r = await fetch("http://127.0.0.1:" + port + "/api/note", {
    method: "POST",
    headers: { "content-type": "application/json", "x-panel-token": token },
    body: JSON.stringify({ uid: "u1", note: "备注" }),
  })
  assert.equal(r.status, 200)
  assert.equal(pool.loadPool().accounts[0].note, "备注")
})

test("账号池落盘为密文", () => {
  const raw = readFileSync(pool.POOL_FILE, "utf8")
  assert.ok(!raw.includes('"refresh_token": "r"'), "不应出现明文 refresh_token")
  assert.equal(JSON.parse(raw).version, 1)
})

test("安全响应头存在", async () => {
  const r = await fetch("http://127.0.0.1:" + port + "/")
  assert.equal(r.headers.get("x-content-type-options"), "nosniff")
  assert.ok((r.headers.get("content-security-policy") || "").includes("default-src 'none'"))
})
