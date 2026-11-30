// 旧版明文池的自动迁移：加密落盘，并把明文改名归档
import { test } from "node:test"
import assert from "node:assert/strict"
import { mkdtempSync, readFileSync, writeFileSync, readdirSync, existsSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"

const home = mkdtempSync(join(tmpdir(), "costrict-migrate-"))
process.env.MAGPIE_COSTRICT_HOME = home

const SECRET = "fake-refresh-token-for-tests-only"
writeFileSync(join(home, "pool.json"), JSON.stringify({
  accounts: [{ uid: "legacy-1", name: "old", access_token: "at", refresh_token: SECRET, primary: true }],
}, null, 2))

const pool = await import("../pool.mjs")

test("首次加载迁移明文池到加密文件", () => {
  const p = pool.loadPool()
  assert.equal(p.accounts.length, 1)
  assert.equal(p.accounts[0].uid, "legacy-1")
  assert.ok(existsSync(pool.POOL_FILE), "应生成加密池")
  const raw = readFileSync(pool.POOL_FILE, "utf8")
  assert.ok(!raw.includes(SECRET), "加密池不应含明文")
})

test("明文文件被改名归档，不再以 pool.json 存在", () => {
  assert.ok(!existsSync(join(home, "pool.json")), "pool.json 应已被改名")
  const moved = readdirSync(home).filter((f) => f.startsWith("pool.json.migrated-"))
  assert.equal(moved.length, 1)
})
