// 服务器地址解析：多来源优先级、格式归一、缺地址时的可读报错
import { test, after } from "node:test"
import assert from "node:assert/strict"
import { mkdtempSync, writeFileSync, readFileSync, existsSync } from "node:fs"
import { join } from "node:path"

const home = mkdtempSync(join(process.env.TEMP || "C:\\Windows\\Temp", "costrict-base-"))
process.env.MAGPIE_COSTRICT_HOME = home
// 故意指向不存在的文件，模拟"新机器没装 CoStrict 客户端"
process.env.COSTRICT_AUTH_FILE = join(home, "no-such-auth.json")
process.env.MAGPIE_PLUGIN_AUTH_FILE = join(home, "no-such-plugin-auth.json")
delete process.env.COSTRICT_BASE_URL

// 面板会随插件启动并占着端口，测试完强制退出，否则 node --test 会一直等
after(() => setTimeout(() => process.exit(0), 50).unref?.())

process.env.COSTRICT_POOL_PANEL_PORT = "18795"

const api = await import("../api.mjs")
const { writeConfig } = await import("../pool.mjs")

test("normalizeBase 补协议、去尾斜杠、截掉多余路径", () => {
  assert.equal(api.normalizeBase("example.com"), "https://example.com")
  assert.equal(api.normalizeBase("https://example.com/"), "https://example.com")
  assert.equal(api.normalizeBase("https://example.com/chat-rag/api/v1"), "https://example.com")
  assert.equal(api.normalizeBase("http://10.0.0.1:8080/x"), "http://10.0.0.1:8080")
  assert.equal(api.normalizeBase(""), "")
  assert.equal(api.normalizeBase("   "), "")
  assert.equal(api.normalizeBase(null), "")
})

test("完全没有配置时 resolveBase 返回空串，而不是乱猜", () => {
  assert.equal(api.resolveBase(), "")
})

test("写进配置后 resolveBase 能读到", () => {
  writeConfig({ base_url: "https://costrict.example.com" })
  assert.equal(api.resolveBase(), "https://costrict.example.com")
})

test("环境变量优先于配置文件", () => {
  process.env.COSTRICT_BASE_URL = "https://from-env.example.com"
  assert.equal(api.resolveBase(), "https://from-env.example.com")
  delete process.env.COSTRICT_BASE_URL
  assert.equal(api.resolveBase(), "https://costrict.example.com")
})

test("缺地址时登录返回 failed 而不是抛 Invalid URL", async () => {
  const mod = await import("../index.mjs")
  const plugin = await mod.CoStrictPlugin()
  // 清掉配置，模拟对方机器第一次安装
  const cfg = join(home, "config.json")
  if (existsSync(cfg)) writeFileSync(cfg, "{}")
  const r = await plugin.auth.methods[0].authorize({})
  assert.equal(r.type, "failed")
  assert.match(r.error, /服务器地址|COSTRICT_BASE_URL/)
})

test("登录对话框填了地址就记住并拼出登录链接", async () => {
  const mod = await import("../index.mjs")
  const plugin = await mod.CoStrictPlugin()
  const r = await plugin.auth.methods[1].authorize({ base_url: "costrict.example.com" })
  assert.ok(r.url, "应返回登录链接")
  assert.match(r.url, /^https:\/\/costrict\.example\.com\/oidc-auth\/api\/v1\/plugin\/login/)
  assert.match(r.url, /machine_code=/)
  // 已落盘
  const saved = JSON.parse(readFileSync(join(home, "config.json"), "utf8"))
  assert.equal(saved.base_url, "https://costrict.example.com")
  assert.equal(api.resolveBase(), "https://costrict.example.com")
})

test("扫码登录方法声明了地址提问，且已配置时不问", async () => {
  const mod = await import("../index.mjs")
  const plugin = await mod.CoStrictPlugin()
  const p = plugin.auth.methods[0].prompts?.[0]
  assert.ok(p, "应有 prompts")
  assert.equal(p.key, "base_url")
  assert.equal(p.type, "text")
  assert.equal(p.condition(), false, "已有地址时不该再问")
})
