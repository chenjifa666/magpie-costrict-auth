// 账号池存储：AES-256-GCM 加密，密钥与数据都在插件目录之外。
//
//   ~/.magpie-costrict-auth/          （可用 MAGPIE_COSTRICT_HOME 覆盖）
//     master.key                       32 字节随机密钥，0600
//     pool.enc.json                    { version, iv, tag, data }，密文
//     transfer.log                     操作流水（明文，但只在这里，不在仓库）
//
// 设计要点：
//   - 任何写入都是「临时文件 + rename」，断电不会留下半个文件。
//   - 解密失败不返回空池：抛错，并把可疑文件改名为 .corrupt-<时间戳>，
//     绝不会让下一次写入覆盖掉真实数据。
//   - 首次运行会把旧的明文 pool.json 迁移进保险箱，然后把它改名归档。
//   - 这不是硬件密钥链：同一个系统用户能同时读到 master.key 和密文。
//     我们只做到「凭证不散落在仓库/日志/内存转储里」，不做更强承诺。

import {
  createCipheriv, createDecipheriv, randomBytes,
} from "node:crypto"
import {
  chmodSync, existsSync, mkdirSync, readFileSync, renameSync, writeFileSync,
} from "node:fs"
import { homedir } from "node:os"
import { dirname, join } from "node:path"
import { fileURLToPath } from "node:url"

export const PLUGIN_DIR = dirname(fileURLToPath(import.meta.url))

const FORMAT = 1
const KEY_BYTES = 32
const MAX_RECORDS = 1000

export const DATA_DIR = process.env.MAGPIE_COSTRICT_HOME || join(homedir(), ".magpie-costrict-auth")
export const POOL_FILE = join(DATA_DIR, "pool.enc.json")
export const KEY_FILE = join(DATA_DIR, "master.key")
export const LOG_FILE = join(DATA_DIR, "transfer.log")
// 插件自己的配置（不是保险箱，内容不含凭据，只有服务器地址等）
export const CONFIG_FILE = join(DATA_DIR, "config.json")

// 旧版明文池可能出现的位置：数据目录、插件目录
const LEGACY_FILES = [join(DATA_DIR, "pool.json"), join(PLUGIN_DIR, "pool.json")]

const EMPTY = { accounts: [] }

class PoolUnreadable extends Error {
  constructor(message, cause) {
    super(message)
    this.name = "PoolUnreadable"
    this.cause = cause
  }
}

function ensureDir() {
  mkdirSync(DATA_DIR, { recursive: true, mode: 0o700 })
}

function machineKey() {
  ensureDir()
  try {
    writeFileSync(KEY_FILE, randomBytes(KEY_BYTES), { mode: 0o600, flag: "wx" })
  } catch (e) {
    if (e?.code !== "EEXIST") throw e
  }
  const key = readFileSync(KEY_FILE)
  if (key.length !== KEY_BYTES) {
    throw new PoolUnreadable("本地密钥文件长度异常（应为 32 字节）；拒绝读取凭证")
  }
  try { chmodSync(KEY_FILE, 0o600) } catch {}
  return key
}

function parseVault(raw) {
  let blob
  try {
    blob = JSON.parse(raw)
  } catch (e) {
    throw new PoolUnreadable("账号池文件无法解析（可能损坏）", e)
  }
  if (
    blob?.version !== FORMAT ||
    typeof blob?.iv !== "string" ||
    typeof blob?.tag !== "string" ||
    typeof blob?.data !== "string"
  ) {
    throw new PoolUnreadable("账号池文件格式无效（版本或字段不符）")
  }
  return blob
}

function decrypt(blob, key) {
  try {
    const decipher = createDecipheriv("aes-256-gcm", key, Buffer.from(blob.iv, "base64"))
    decipher.setAuthTag(Buffer.from(blob.tag, "base64"))
    const plain = Buffer.concat([
      decipher.update(Buffer.from(blob.data, "base64")),
      decipher.final(),
    ])
    const pool = JSON.parse(plain.toString("utf8"))
    if (!pool || !Array.isArray(pool.accounts)) throw new Error("账本结构不符")
    if (pool.accounts.length > MAX_RECORDS) throw new Error("账号数量超过上限")
    return pool
  } catch (e) {
    throw new PoolUnreadable("账号池解密失败；检查密钥与文件完整性（密文可能被截断或篡改）", e)
  }
}

function readVault() {
  const key = machineKey()
  const blob = parseVault(readFileSync(POOL_FILE, "utf8"))
  return decrypt(blob, key)
}

function quarantine(why) {
  // 把读不懂的文件留证，避免下一次写入把它盖掉
  try {
    const to = POOL_FILE + ".corrupt-" + new Date().toISOString().replace(/[:.]/g, "-")
    renameSync(POOL_FILE, to)
    console.warn("[costrict-pool] " + why + "；已把原文件另存为 " + to)
    return to
  } catch {
    return null
  }
}

function migrateLegacy() {
  for (const legacy of LEGACY_FILES) {
    if (!existsSync(legacy)) continue
    let pool
    try {
      pool = JSON.parse(readFileSync(legacy, "utf8"))
    } catch {
      continue
    }
    if (!pool || !Array.isArray(pool.accounts)) continue
    writeVault(pool)
    try {
      renameSync(legacy, legacy + ".migrated-" + new Date().toISOString().replace(/[:.]/g, "-"))
    } catch {}
    console.info("[costrict-pool] 已把明文账号池迁移进加密保险箱（" + pool.accounts.length + " 个账号）")
    return pool
  }
  return null
}

export function loadPool() {
  ensureDir()
  if (existsSync(POOL_FILE)) {
    try {
      return readVault()
    } catch (e) {
      if (e instanceof PoolUnreadable) {
        quarantine(e.message)
        throw e
      }
      throw e
    }
  }
  const migrated = migrateLegacy()
  if (migrated) return migrated
  return { ...EMPTY }
}

/** 不抛错版本：给 HTTP 面板用，损坏时返回错误信息而不是 500 崩溃。 */
export function loadPoolSafe() {
  try {
    return { pool: loadPool(), error: null }
  } catch (e) {
    return { pool: { ...EMPTY }, error: e?.message || String(e) }
  }
}

function writeVault(pool) {
  if (!pool || !Array.isArray(pool.accounts)) throw new Error("写入的账号池结构无效")
  if (pool.accounts.length > MAX_RECORDS) throw new Error("账号数量超过 " + MAX_RECORDS)
  ensureDir()
  const key = machineKey()
  const iv = randomBytes(12)
  const cipher = createCipheriv("aes-256-gcm", key, iv)
  const data = Buffer.concat([
    cipher.update(JSON.stringify(pool), "utf8"),
    cipher.final(),
  ])
  const blob = JSON.stringify({
    version: FORMAT,
    iv: iv.toString("base64"),
    tag: cipher.getAuthTag().toString("base64"),
    data: data.toString("base64"),
  })
  const tmp = POOL_FILE + "." + randomBytes(6).toString("hex") + ".tmp"
  writeFileSync(tmp, blob, { mode: 0o600, flag: "wx" })
  renameSync(tmp, POOL_FILE)
  try { chmodSync(POOL_FILE, 0o600) } catch {}
}

export function savePool(pool) {
  writeVault(pool)
  return pool
}

// ---- 账号操作 ---------------------------------------------------------------

export function getAccount(pool, uid) {
  if (!uid) return null
  return (pool?.accounts || []).find((a) => a.uid === uid) || null
}

export function primaryAccount(pool) {
  const list = pool?.accounts || []
  return list.find((a) => a.primary) || list[0] || null
}

/** 同 uid 覆盖更新（同一个人只占一席），备注等本地字段保留。 */
export function upsertAccount(pool, rec) {
  if (!rec?.uid) throw new Error("账号缺少 uid")
  const list = pool.accounts || (pool.accounts = [])
  const i = list.findIndex((a) => a.uid === rec.uid)
  if (i >= 0) {
    const had = list[i]
    list[i] = {
      ...had,
      ...rec,
      note: rec.note ?? had.note ?? "",
      primary: rec.primary ?? had.primary ?? false,
      disabled: rec.disabled ?? had.disabled ?? false,
      addedAt: had.addedAt ?? rec.addedAt ?? Date.now(),
    }
  } else {
    list.push({
      disabled: false,
      primary: list.length === 0,
      note: "",
      addedAt: Date.now(),
      ...rec,
    })
  }
  if (!list.some((a) => a.primary) && list.length) list[0].primary = true
  savePool(pool)
  return getAccount(pool, rec.uid)
}

export function removeAccount(pool, uid) {
  const before = pool.accounts.length
  pool.accounts = pool.accounts.filter((a) => a.uid !== uid)
  if (pool.accounts.length !== before) {
    if (!pool.accounts.some((a) => a.primary) && pool.accounts.length > 0) pool.accounts[0].primary = true
    savePool(pool)
    return true
  }
  return false
}

export function setPrimary(pool, uid) {
  let hit = false
  for (const a of pool.accounts) {
    if (a.uid === uid) { a.primary = true; hit = true } else { a.primary = false }
  }
  if (hit) savePool(pool)
  return hit
}

export function setDisabled(pool, uid, disabled) {
  const a = getAccount(pool, uid)
  if (!a) return false
  a.disabled = !!disabled
  savePool(pool)
  return true
}

export function setNote(pool, uid, note) {
  const a = getAccount(pool, uid)
  if (!a) return false
  a.note = String(note ?? "").trim()
  savePool(pool)
  return true
}

export function updateTokens(pool, uid, accessToken, refreshToken) {
  const a = getAccount(pool, uid)
  if (!a) return null
  a.access_token = accessToken
  if (refreshToken) a.refresh_token = refreshToken
  a.lastRefreshAt = Date.now()
  savePool(pool)
  return a
}

export function appendLog(line) {
  try {
    ensureDir()
    const stamp = new Date().toISOString()
    writeFileSync(LOG_FILE, "[" + stamp + "] " + line + "\n", { flag: "a", mode: 0o600 })
  } catch {}
}

// ---- 插件配置（明文，不含凭据）---------------------------------------------
// 只放用户自己也能看到的东西：服务器地址、面板偏好。放这里是为了让
// 「登录时填过一次」之后，config / loader / 面板都能读到，不用再配环境变量。

export function readConfig() {
  try {
    const j = JSON.parse(readFileSync(CONFIG_FILE, "utf8"))
    return j && typeof j === "object" && !Array.isArray(j) ? j : {}
  } catch {
    return {}
  }
}

export function writeConfig(patch) {
  if (!patch || typeof patch !== "object") return readConfig()
  const next = { ...readConfig(), ...patch }
  try {
    ensureDir()
    const tmp = CONFIG_FILE + "." + randomBytes(6).toString("hex") + ".tmp"
    writeFileSync(tmp, JSON.stringify(next, null, 2), { mode: 0o600, flag: "wx" })
    renameSync(tmp, CONFIG_FILE)
  } catch {}
  return next
}

export const _internal = { FORMAT, KEY_BYTES, MAX_RECORDS, PoolUnreadable, readVault, writeVault, readConfig, writeConfig }
