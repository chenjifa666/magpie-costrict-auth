// CoStrict API client —— 全部端点契约均经过真实验证（2026-11-26 自转 1 Credit 闭环实测）。
//
//   GET  /oidc-auth/api/v1/manager/userinfo        → {uuid, isStar, githubName, isPrivate, phone, username}
//   GET  /quota-manager/api/v1/quota               → {total_quota, used_quota, remaining_quota, quota_list:[{amount, expiry_date, source}]}
//   POST /oidc-auth/api/v1/plugin/login/token      {refresh_token} → {access_token, refresh_token}
//   GET  /ai-gateway/api/v1/models                 → live 模型列表
//   浏览器登录：GET /oidc-auth/api/v1/plugin/login（扫码页） + /plugin/login/token（轮询取 token）

import { readFileSync } from "node:fs"
import { homedir } from "node:os"
import { join } from "node:path"
import { randomBytes } from "node:crypto"
import { readConfig } from "./pool.mjs"

// CoStrict 部署地址必须显式提供：环境变量 COSTRICT_BASE_URL，或本机
// ~/.costrict/share/auth.json 里的 base_url。这里不写死任何厂商/内部域名。
export const DEFAULT_BASE = process.env.COSTRICT_BASE_URL || ""

// normalizeBase 把用户手填/环境变量里给的地址收拾成可用的 origin：
// 补协议、去尾斜杠、去 #fragment。空值或明显不像地址的返回 ""。
// CoStrict 的地址只到 origin（后面接 /chat-rag、/quota-manager 等），
// 所以这里也顺手把误填的路径截掉，避免拼出 /v1/chat-rag/... 这种。
export function normalizeBase(v) {
  let s = String(v ?? "").trim()
  if (!s) return ""
  if (!/^https?:\/\//i.test(s)) {
    // 只写了主机名时按 https 补；localhost/IP 也按 https 尝试更安全
    s = "https://" + s.replace(/^\/+/, "")
  }
  try {
    const u = new URL(s)
    if (!u.hostname) return ""
    return u.origin
  } catch {
    return ""
  }
}
export const API_VERSION = "1.2.84"

export const AUTH_FILE = process.env.COSTRICT_AUTH_FILE || join(homedir(), ".costrict", "share", "auth.json")

// ---- 强制直连（屏蔽系统/全局代理，同 costrict-local-auth 的做法）----
function enforceDirect() {
  delete process.env.HTTP_PROXY
  delete process.env.HTTPS_PROXY
  delete process.env.http_proxy
  delete process.env.https_proxy
  delete process.env.ALL_PROXY
  delete process.env.all_proxy
}

export function directFetch(input, init) {
  enforceDirect()
  const options = { ...init }
  delete options.agent
  delete options.dispatcher
  // bun 的 fetch：proxy:undefined = 不走任何代理；不影响插件宿主里其它 fetch
  options.proxy = undefined
  return fetch(input, options)
}

// ---- helpers ----------------------------------------------------------------

export function rootBase(base) {
  return String(base || DEFAULT_BASE).split("#")[0].replace(/[^a-zA-Z0-9:/.-]+$/, "")
}

function authHeaders(token, json = true) {
  const h = { Authorization: "Bearer " + token, "X-Costrict-Version": API_VERSION }
  if (json) h["Content-Type"] = "application/json"
  return h
}

async function getJson(base, path, token, timeoutMs = 15000) {
  const res = await directFetch(rootBase(base) + path, {
    headers: authHeaders(token),
    signal: AbortSignal.timeout(timeoutMs),
  })
  let body = null
  try { body = await res.json() } catch {}
  return { status: res.status, ok: res.ok, body }
}

async function postJson(base, path, token, data, timeoutMs = 20000) {
  const res = await directFetch(rootBase(base) + path, {
    method: "POST",
    headers: authHeaders(token),
    body: JSON.stringify(data),
    signal: AbortSignal.timeout(timeoutMs),
  })
  let body = null
  try { body = await res.json() } catch {}
  return { status: res.status, ok: res.ok, body }
}

// 业务失败（HTTP 200 但 success:false，或非 2xx）→ 抛出带 message 的错误；
// 网络异常直接抛。调用方只关心成功时的 data 和 401（token 失效）。
function unwrap(r, what) {
  const b = r.body
  // token 失效：HTTP 401，或 HTTP 400 + tokenInvalid 类错误码（实测 userinfo 会这样答）
  if (r.status === 401 || /token_?invalid/i.test(String(b?.code || ""))) {
    const e = new Error(b?.message || "登录已失效（token 无效）")
    e.status = 401
    throw e
  }
  if (!r.ok || b?.success === false) {
    throw new Error(`${what}失败：HTTP ${r.status} ${b?.code || ""} ${b?.message || ""}`.trim())
  }
  return b?.data ?? b
}

// ---- identity：token 属于谁（JWT sub / name）--------------------------------

export function identityOf(token) {
  try {
    const parts = String(token || "").split(".")
    if (parts.length !== 3) return null
    const b = parts[1].replace(/-/g, "+").replace(/_/g, "/")
    const pad = b + "=".repeat((4 - (b.length % 4)) % 4)
    const j = JSON.parse(Buffer.from(pad, "base64").toString("utf8"))
    const uid = String(j?.sub ?? j?.user_id ?? j?.userId ?? "")
    if (!uid) return null
    return { uid, name: String(j?.name ?? j?.preferred_username ?? "") || uid }
  } catch {
    return null
  }
}

export function identityFields(token) {
  const who = identityOf(token)
  return who ? { uid: who.uid, accountId: who.name || who.uid, name: who.name || who.uid } : {}
}

// ---- 本机 CoStrict CLI/VSCode 已登录账号（只读）----------------------------

export function localAuth() {
  try {
    return JSON.parse(readFileSync(AUTH_FILE, "utf8"))
  } catch {
    return null
  }
}

// ---- 账号信息 / 额度 / 审计 ---------------------------------------------------

export async function fetchUserinfo(token, base) {
  return unwrap(await getJson(base, "/oidc-auth/api/v1/manager/userinfo", token, 15000), "获取账号信息")
}

export async function fetchQuotaRaw(token, base) {
  return unwrap(await getJson(base, "/quota-manager/api/v1/quota", token, 15000), "查询额度")
}

// ---- 划转（官方兑换码两段式）--------------------------------------------------

// 兑换结果归一化：成功 / 部分成功（部分额度到期失效）/ 已兑换 / 其它业务错误
// ---- token 刷新 --------------------------------------------------------------

export async function refreshToken(refreshToken, base) {
  const res = await directFetch(rootBase(base) + "/oidc-auth/api/v1/plugin/login/token", {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-Costrict-Version": API_VERSION },
    body: JSON.stringify({ refresh_token: refreshToken }),
    signal: AbortSignal.timeout(15000),
  })
  if (!res.ok) return null
  const j = await res.json().catch(() => null)
  const d = j?.data
  if (d?.access_token) return { access_token: d.access_token, refresh_token: d.refresh_token || refreshToken }
  return null
}

// token 死活：userinfo 401 = 失效；网络错误 = 未知（按存活处理）
export async function tokenAlive(token, base) {
  try {
    await fetchUserinfo(token, base)
    return true
  } catch (e) {
    if (e?.status === 401) return false
    return true
  }
}

// ---- 额度缓存（按 base|token，60s TTL + 并发去重 + 失败退避 15s）--------------
// 面板是交互式刷新，TTL 比参考插件（5min）短；划转完成后主动 invalidate。

const QUOTA_FRESH_MS = 60 * 1000
const QUOTA_RETRY_MS = 15 * 1000
const quotaCaches = new Map() // "base|token" -> {at, value, asking, failed}

function quotaCacheOf(token, base) {
  const key = rootBase(base) + "|" + String(token || "")
  let c = quotaCaches.get(key)
  if (!c) {
    c = { at: 0, value: null, asking: null, failed: 0 }
    quotaCaches.set(key, c)
  }
  return c
}

export function invalidateQuota(token, base) {
  const c = quotaCacheOf(token, base)
  c.at = 0
  c.value = null
  c.failed = 0
}

export async function quotaOf(token, base) {
  const cache = quotaCacheOf(token, base)
  const now = Date.now()
  if (cache.value && now - cache.at < QUOTA_FRESH_MS) return cache.value
  if (cache.failed && now - cache.failed < QUOTA_RETRY_MS) return cache.value ?? null
  cache.asking ??= (async () => {
    try {
      const q = await fetchQuotaRaw(token, base)
      cache.value = q
      cache.at = Date.now()
      cache.failed = 0
      return q
    } catch (e) {
      cache.failed = Date.now()
      if (e?.status === 401) throw e
      return cache.value ?? null
    } finally {
      cache.asking = null
    }
  })()
  return cache.asking
}

// ---- 过期判定（服务端不返回 is_expired，前端按日期算）------------------------

export function isExpired(expiryDate) {
  const at = Date.parse(expiryDate || "")
  return Number.isFinite(at) && at < Date.now()
}

// ---- 浏览器扫码登录（OIDC plugin login，与 VSCode 扩展同流程）----------------

export function getMachineCode() {
  try {
    const id = readFileSync(join(homedir(), ".costrict", ".clientId"), "utf8").trim()
    if (id) return id
  } catch {}
  try {
    const a = localAuth()
    if (a?.machine_id) return a.machine_id
  } catch {}
  try {
    const d = JSON.parse(readFileSync(join(homedir(), ".costrict", "share", "device_v2.json"), "utf8"))
    if (d?.device_id) return d.device_id
  } catch {}
  return randomBytes(32).toString("hex")
}

export function generateState() {
  return Math.random().toString(36).substring(2) + Date.now().toString(36)
}

function loginParams(machineCode, state) {
  return {
    machine_code: machineCode,
    state,
    provider: "casdoor",
    plugin_version: API_VERSION,
    vscode_version: "1.95.0",
    uri_scheme: "vscode",
  }
}

export function loginUrl(base, machineCode, state) {
  const url = new URL(rootBase(base) + "/oidc-auth/api/v1/plugin/login")
  for (const [k, v] of Object.entries(loginParams(machineCode, state))) url.searchParams.set(k, v)
  return url.toString()
}

// 轮询一次（3s 一次、最多 80 次由调用方控制）；返回 null = 还没登录完成
export async function pollLoginToken(base, machineCode, state) {
  const url = new URL(rootBase(base) + "/oidc-auth/api/v1/plugin/login/token")
  for (const [k, v] of Object.entries(loginParams(machineCode, state))) url.searchParams.set(k, v)
  try {
    const res = await directFetch(url.toString(), { signal: AbortSignal.timeout(15000) })
    if (!res.ok) return null
    const body = await res.json().catch(() => null)
    if (!body) return null
    const d = body.data
    if (d && typeof d === "object" && d.access_token) return d
    if (body.access_token) return body
    if (d?.tokens?.access_token) return { ...d.tokens, state: d.state ?? body.state }
    return null
  } catch {
    return null
  }
}

// ---- 模型列表（live + 静态兜底）----------------------------------------------

export const MODELS = {
  Auto: { name: "Auto", limit: { context: 200000, output: 32768 }, tool_call: true },
  "Tencent-deepseek-v4-pro": { name: "DeepSeek V4 Pro", limit: { context: 1024000, output: 32768 }, tool_call: true },
  "Baidu-glm-5.3": { name: "GLM 5.3", limit: { context: 1024000, output: 32768 }, tool_call: true },
  "Tencent-kimi-k2.6": { name: "Kimi K2.6", limit: { context: 200000, output: 32768 }, tool_call: true, modalities: { input: ["text", "image"] } },
}

function modelOf(m, fallback) {
  const base = fallback[m.id] || {}
  return {
    ...base,
    id: m.id,
    name: base.name || m.id,
    limit: { context: m.contextWindow ?? 200000, output: m.maxTokens ?? 32768 },
    tool_call: true,
    modalities: m.supportsImages ? { input: ["text", "image"] } : { input: ["text"] },
    reasoning: !!m.supportsReasoningBudget,
  }
}

export async function liveModels(token, base, fallback = MODELS) {
  try {
    const r = await directFetch(rootBase(base) + "/ai-gateway/api/v1/models", {
      headers: authHeaders(token, false),
      signal: AbortSignal.timeout(15000),
    })
    if (!r.ok) return fallback
    const j = await r.json().catch(() => null)
    const rows = j?.data || []
    if (!rows.length) return fallback
    return Object.fromEntries(rows.map((m) => [m.id, modelOf(m, fallback)]))
  } catch {
    return fallback
  }
}

export const chatBase = (base) => rootBase(base) + "/chat-rag/api/v1"


function quotaWindow(q) {
  const limit = Number(q?.total_quota)
  if (!(limit > 0)) return null
  const used = Number(q?.used_quota) || 0
  const w = {
    name: "配额",
    used: (100 * used) / limit,
    display: trimNum(used) + " / " + trimNum(limit) + " 配额",
    amount: used,
    limit,
    unit: "配额",
  }
  let soonest = 0
  let span = 0
  for (const p of q?.quota_list ?? []) {
    const at = Date.parse(p?.expiry_date || "")
    if (Number.isFinite(at) && at > 0) {
      if (!soonest || at < soonest) soonest = at
    }
    const amt = Number(p?.amount) || 0
    if (amt > 0 && Number.isFinite(at) && at > Date.now()) {
      span = Math.max(span, Math.round((at - Date.now()) / 1000))
    }
  }
  if (soonest) w.resetsAt = new Date(soonest).toISOString()
  if (span > 0) w.span = span
  return { plan: "CoStrict", windows: [w] }
}

// ---- 服务器地址解析（index 与面板共用这一份）--------------------------------
// 顺序：环境变量 → 本插件配置 → 本机 CoStrict auth.json → magpie 已登录账号 → DEFAULT_BASE
// 都没有返回 ""，由调用方给出可读提示。

function magpiePluginAuthBase() {
  try {
    const file = process.env.MAGPIE_PLUGIN_AUTH_FILE
      || join(homedir(), ".config", "magpie", "plugin-auth.json")
    const j = JSON.parse(readFileSync(file, "utf8"))
    for (const [key, v] of Object.entries(j || {})) {
      if (key !== "costrict" && !key.startsWith("costrict#")) continue
      const b = normalizeBase(v?.metadata?.base_url)
      if (b) return b
    }
  } catch {}
  return ""
}

export function resolveBase() {
  return (
    normalizeBase(process.env.COSTRICT_BASE_URL) ||
    normalizeBase(readConfig()?.base_url) ||
    normalizeBase(localAuth()?.base_url) ||
    magpiePluginAuthBase() ||
    normalizeBase(DEFAULT_BASE) ||
    ""
  )
}

export const NO_BASE_HINT =
  "还没有 CoStrict 服务器地址。请填写服务器地址（例如公司内部的 CoStrict 地址），" +
  "或设置环境变量 COSTRICT_BASE_URL 后重启 magpie。"

// ---- 纯工具（URL 拼接 / 数字格式）------------------------------------------
function joinUrl(base, path) {
  return String(base).replace(/\/+$/, "") + "/" + String(path).replace(/^\/+/, "")
}

function oidcBase(a) {
  return rootBase(a) + "/oidc-auth/api/v1"
}

function quotaBase(a) {
  return rootBase(a) + "/quota-manager/api/v1"
}

function modelsBase(a) {
  return rootBase(a) + "/ai-gateway/api/v1"
}

function trimNum(n) {
  return Number.isInteger(n) ? String(n) : String(Math.round(n * 10) / 10)
}

// ---- 供 index.mjs 复用的底层件（单一真相源）---------------------------------
export {
  joinUrl, oidcBase, quotaBase, modelsBase,
  quotaWindow, trimNum, enforceDirect, modelOf, quotaCacheOf,
}
