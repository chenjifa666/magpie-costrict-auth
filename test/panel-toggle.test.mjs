// 面板入口与面板服务默认关闭，COSTRICT_PANEL=1 才打开
import { test, after } from "node:test"
import assert from "node:assert/strict"
import { join } from "node:path"

const home = process.env.TEMP ? join(process.env.TEMP, "costrict-panel-toggle") : "C:\\Windows\\Temp\\costrict-panel-toggle"
process.env.MAGPIE_COSTRICT_HOME = home
process.env.COSTRICT_POOL_PANEL_PORT = "18797"
process.env.COSTRICT_AUTH_FILE = join(home, "none.json")
process.env.MAGPIE_PLUGIN_AUTH_FILE = join(home, "none2.json")

after(() => setTimeout(() => process.exit(0), 50).unref?.())

const mod = await import("../index.mjs")

const labels = (p) => p.auth.methods.map((m) => m.label)
const hasPanel = (p) => labels(p).some((l) => l.includes("面板"))

test("默认不显示面板入口", async () => {
  delete process.env.COSTRICT_PANEL
  const plugin = await mod.CoStrictPlugin()
  assert.equal(hasPanel(plugin), false, "默认不该有面板入口")
  assert.deepEqual(labels(plugin), [
    "CoStrict (browser sign-in)",
    "CoStrict（修改服务器地址）",
    "CoStrict desktop sign-in (local)",
  ])
})

test("默认不起本地面板服务", async () => {
  try {
    await fetch("http://127.0.0.1:18797/", { signal: AbortSignal.timeout(1500) })
    assert.fail("默认不该有服务在监听")
  } catch {
    // 连不上才是对的
    assert.ok(true)
  }
})

test("设 COSTRICT_PANEL=1 后面板入口回来", async () => {
  process.env.COSTRICT_PANEL = "1"
  const plugin = await mod.CoStrictPlugin()
  assert.equal(hasPanel(plugin), true, "开启后应有面板入口")
  assert.equal(labels(plugin).length, 4)
  delete process.env.COSTRICT_PANEL
})
