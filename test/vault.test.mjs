// 保险箱基本行为：加密落盘、往返一致、篡改检测、损坏隔离、密钥不覆盖
import { test } from "node:test"
import assert from "node:assert/strict"
import { mkdtempSync, readFileSync, writeFileSync, existsSync, readdirSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"

const home = mkdtempSync(join(tmpdir(), "costrict-vault-"))
process.env.MAGPIE_COSTRICT_HOME = home

const mod = await import("../pool.mjs")
const pool = mod

const SECRET = "fake-refresh-token-for-tests-only"

test("空目录读出空池", () => {
  const p = pool.loadPool()
  assert.deepEqual(p.accounts, [])
})

test("写入后落盘为密文，明文不出现在文件里", () => {
  pool.savePool({
    accounts: [{
      uid: "u-1", name: "tester", note: "备注",
      access_token: "at-" + SECRET, refresh_token: SECRET,
      base_url: "https://example.invalid", addedAt: Date.now(), primary: true, disabled: false,
    }],
  })
  const raw = readFileSync(pool.POOL_FILE, "utf8")
  assert.ok(!raw.includes(SECRET), "密文文件里不应出现明文 token")
  assert.ok(!raw.includes("at-" + SECRET), "密文文件里不应出现明文 access_token")
  const blob = JSON.parse(raw)
  assert.equal(blob.version, 1)
  for (const k of ["iv", "tag", "data"]) assert.equal(typeof blob[k], "string")
})

test("重新加载后内容一致", () => {
  const p = pool.loadPool()
  assert.equal(p.accounts.length, 1)
  assert.equal(p.accounts[0].uid, "u-1")
  assert.equal(p.accounts[0].refresh_token, SECRET)
  assert.equal(p.accounts[0].note, "备注")
})

test("密钥是 32 字节且第二次加载不覆盖", () => {
  const k1 = readFileSync(pool.KEY_FILE)
  assert.equal(k1.length, 32)
  pool.loadPool()
  const k2 = readFileSync(pool.KEY_FILE)
  assert.deepEqual(k1, k2, "master.key 不应被重新生成")
})

test("密文被篡改 → 抛错并隔离原文件，不静默清空", () => {
  const blob = JSON.parse(readFileSync(pool.POOL_FILE, "utf8"))
  // 改一个字节的密文，GCM 认证会失败
  const buf = Buffer.from(blob.data, "base64")
  buf[0] ^= 0xff
  blob.data = buf.toString("base64")
  writeFileSync(pool.POOL_FILE, JSON.stringify(blob))

  assert.throws(() => pool.loadPool(), /解密失败|无法解析|格式无效/)
  const quarantined = readdirSync(home).filter((f) => f.startsWith("pool.enc.json.corrupt-"))
  assert.equal(quarantined.length, 1, "损坏的文件应被另存备查")
})

test("隔离后可重新建立干净的空池", () => {
  assert.deepEqual(pool.loadPool().accounts, [])
})

test("损坏时 safe 版本返回 error 而不是抛错", () => {
  writeFileSync(pool.POOL_FILE, "{ not a vault }")
  const { pool: p, error } = pool.loadPoolSafe()
  assert.deepEqual(p.accounts, [], "损坏时应给出空池，便于面板展示")
  assert.ok(error, "应带回错误信息供界面提示")
})
