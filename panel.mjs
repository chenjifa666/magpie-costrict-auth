// 管理面板：仅监听 127.0.0.1 的轻量 HTTP 服务（无第三方依赖）。
//
//   GET  /                       → panel.html（单页管理界面）
//   GET  /api/state              → 全池账号 + 额度 + 健康（token 打码，不外泄）
//   POST /api/add                → 发起扫码添加账号（返回登录 URL，后台轮询 token）
//   GET  /api/add/status         → 添加进度
//   POST /api/import-magpie      → 从 magpie 的 plugin-auth.json 收编全部 costrict* 账号（只读）
//   POST /api/relogin            → {uid} 失效账号原位重登（扫码，同 uid 覆盖更新，备注保留）
//   POST /api/import-local       → 导入本机 ~/.costrict/share/auth.json 账号（只读）
//   POST /api/refresh            → {uid?} 失效额度缓存并重新拉取 / 强制刷 token
//   POST /api/remove             → {uid} 移除账号
//   POST /api/primary           → {uid} 设为主账号
//   POST /api/note               → {uid, note} 设置账号备注（"谁的账号"）

import { createServer } from "node:http"
import { createHash, randomBytes } from "node:crypto"
import { spawn } from "node:child_process"
import { readFileSync } from "node:fs"
import { homedir } from "node:os"
import { join } from "node:path"
import * as api from "./api.mjs"
import {
  loadPool, loadPoolSafe, savePool, getAccount, primaryAccount, upsertAccount, removeAccount,
  setPrimary, setNote, updateTokens, PLUGIN_DIR, POOL_FILE, DATA_DIR,
} from "./pool.mjs"

const PORT_BASE = Number(process.env.COSTRICT_POOL_PANEL_PORT) || 17741
const PORT_TRIES = 5
const HTML_FILE = join(PLUGIN_DIR, "panel.html")
// magpie 插件宿主的认证存储（只读）：costrict / costrict#xxxx 各行为一个已登录账号
const MAGPIE_PLUGIN_AUTH = process.env.MAGPIE_PLUGIN_AUTH_FILE || join(homedir(), ".config", "magpie", "plugin-auth.json")

let server = null
let port = 0

// ---- 面板鉴权 ---------------------------------------------------------------
// 这是本机回环上的一个小 HTTP 服务，能删账号、能改备注，所以必须挡住
// 「别的网页替用户发请求」（CSRF）和「域名重绑定后读走账号信息」。
// 四道闸：
//   1. Host 头必须是 127.0.0.1:<本端口>   —— 重绑定会让 Host 变成攻击者域名
//   2. Origin 只接受缺失或 "null"（沙箱 iframe）—— 任何真实站点都会被拒
//   3. 写操作必须 Content-Type: application/json —— 挡掉表单/纯文本简单请求
//   4. 能力令牌：打开面板时下发的随机值，页面用 X-Panel-Token 回传
const PANEL_TOKEN = randomBytes(24).toString("hex")
const MAX_BODY = 256 * 1024

function deny(res, code, msg) {
  res.writeHead(code, { "Content-Type": "application/json; charset=utf-8" })
  res.end(JSON.stringify({ ok: false, error: msg }))
}

function localHosts(p) {
  return ["127.0.0.1:" + p, "localhost:" + p]
}

function guarded(req, res, p) {
  const host = String(req.headers.host || "")
  if (!localHosts(p).includes(host)) return deny(res, 403, "invalid host")
  const origin = req.headers.origin
  if (origin && origin !== "null") return deny(res, 403, "cross-origin denied")
  if (req.method !== "GET" && req.method !== "HEAD") {
    if (!String(req.headers["content-type"] || "").startsWith("application/json"))
      return deny(res, 403, "json required")
  }
  return true
}

function setSecurityHeaders(res) {
  res.setHeader("Cache-Control", "no-store")
  res.setHeader("X-Content-Type-Options", "nosniff")
  res.setHeader("Referrer-Policy", "no-referrer")
  res.setHeader(
    "Content-Security-Policy",
    "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:; connect-src 'self'; form-action 'none'; base-uri 'none'",
  )
}

// ---- 工具 --------------------------------------------------------------------

const sleep = (ms) => new Promise((r) => setTimeout(r, ms))
const mask = (s) => (s ? String(s).slice(0, 4) + "…" + String(s).slice(-4) : "")
const sha256hex = (s) => createHash("sha256").update(String(s || "")).digest("hex")

function openBrowser(url) {
  try {
    if (process.platform === "win32") {
      spawn("cmd", ["/c", "start", "", url], { detached: true, stdio: "ignore", windowsHide: true }).unref()
    } else if (process.platform === "darwin") {
      spawn("open", [url], { detached: true, stdio: "ignore" }).unref()
    } else {
      spawn("xdg-open", [url], { detached: true, stdio: "ignore" }).unref()
    }
    return true
  } catch {
    return false
  }
}
export { openBrowser }

function sendJson(res, code, obj) {
  const body = JSON.stringify(obj)
  res.writeHead(code, { "Content-Type": "application/json; charset=utf-8" })
  res.end(body)
}

async function readBody(req) {
  const chunks = []
  let total = 0
  for await (const c of req) {
    total += c.length
    if (total > MAX_BODY) throw new Error("请求体过大")
    chunks.push(c)
  }
  try { return JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}") } catch { return {} }
}

// magpieTokenFor 找 magpie 里同一 uid 的当前 token（只读）。
// 从 magpie 收编的账号不持有 refresh token，过期后靠它跟上 magpie 的续期。
function magpieTokenFor(uid) {
  try {
    const j = JSON.parse(readFileSync(MAGPIE_PLUGIN_AUTH, "utf8"))
    for (const [key, v] of Object.entries(j)) {
      if (key !== "costrict" && !key.startsWith("costrict#")) continue
      const who = api.identityOf(v?.key)
      if (who?.uid === uid && v?.key) {
        return { token: v.key, base: v.metadata?.base_url || "" }
      }
    }
  } catch {}
  return null
}

// 401 自动续期（面板路径专用）：自持 refresh token 的自己刷；
// 从 magpie 收编的只回读 magpie 那份，绝不双写。
async function withAuth(account, fn) {
  try {
    return await fn(account)
  } catch (e) {
    if (e?.status !== 401) throw e
    if (account.tokenSource === "magpie") {
      const latest = magpieTokenFor(account.uid)
      if (latest?.token && latest.token !== account.access_token) {
        updateTokens(loadPool(), account.uid, latest.token, "")
        account.access_token = latest.token
        return await fn(account)
      }
      throw e
    }
    if (!account.refresh_token) throw e
    const fresh = await api.refreshToken(account.refresh_token, account.base_url)
    if (!fresh) throw e
    updateTokens(loadPool(), account.uid, fresh.access_token, fresh.refresh_token)
    Object.assign(account, { access_token: fresh.access_token, refresh_token: fresh.refresh_token })
    return await fn(account)
  }
}

// ---- 状态汇总（token 不出面板进程）-------------------------------------------

async function accountState(a) {
  const out = {
    uid: a.uid, name: a.name, uuid: a.uuid, note: a.note || "", primary: !!a.primary, disabled: !!a.disabled,
    isStar: a.isStar, base: api.rootBase(a.base_url), health: "ok", healthNote: "",
    total: 0, used: 0, remaining: 0, quota_list: [],
  }
  try {
    const q = await withAuth(a, (x) => api.quotaOf(x.access_token, x.base_url))
    if (q) {
      out.total = Number(q.total_quota) || 0
      out.used = Number(q.used_quota) || 0
      out.remaining = Number(q.remaining_quota) || 0
      out.quota_list = (q.quota_list || []).map((x) => ({
        amount: Number(x.amount) || 0,
        expiry_date: x.expiry_date,
        source: x.source || "",
        is_expired: api.isExpired(x.expiry_date),
      }))
    }
    // quota 接口若返回 is_star 字符串（"true"放行 / "false"前端禁用 / 缺省放行）
    if (q && typeof q.is_star === "string") out.isStar = q.is_star === "true"
  } catch (e) {
    if (e?.status === 401) {
      out.health = "invalid"
      out.healthNote = "登录已失效，请移除后重新扫码添加"
    } else {
      out.health = "unknown"
      out.healthNote = e?.message || "额度读取失败"
    }
  }
  // quota 能答但 oidc-auth 可能已不认这个 token（实测存在）：
  // uuid 缺失时顺带验活 + 补全 uuid，失效账号明确标注
  if (out.health === "ok" && !out.uuid) {
    try {
      const info = await withAuth(a, (x) => api.fetchUserinfo(x.access_token, x.base_url))
      if (info?.uuid) {
        a.uuid = info.uuid
        out.uuid = info.uuid
        if (typeof info.isStar === "boolean") { a.isStar = info.isStar; out.isStar = info.isStar }
        savePool(loadPool())
      }
    } catch (e) {
      if (e?.status === 401) {
        out.health = "invalid"
        out.healthNote = "登录已失效（quota 仍有旧数据），请移除后重新扫码添加"
      }
    }
  }
  return out
}

async function poolState() {
  const pool = loadPool()
  const accounts = []
  for (const a of pool.accounts) accounts.push(await accountState(a))
  const primary = primaryAccount(pool)
  return {
    ok: true, port,
    primaryUid: primary?.uid || null,
    accounts,
    add: addJob ? { ...addJob, machineCode: undefined } : null,
  }
}

// ---- 扫码添加账号（后台轮询）--------------------------------------------------

let addJob = null

// targetUid 非空 = 原位重登模式：扫码结果必须仍是同一 uid，否则拒绝覆盖（防扫错号）
export function startAddAccount(targetUid = null) {
  if (addJob && addJob.status === "pending") return addJob
  const pool = loadPool()
  const base = api.rootBase(pool.accounts[0]?.base_url) || api.resolveBase()
  if (!base) {
    // 面板也要能用同一句话解释清楚：地址没配，扫码页没法拼
    addJob = { status: "failed", base, state: "", loginUrl: "", startedAt: Date.now(), uid: null, name: "", error: api.NO_BASE_HINT }
    return addJob
  }
  const state = api.generateState()
  const machineCode = api.getMachineCode()
  addJob = {
    status: "pending", base, state, machineCode, targetUid,
    loginUrl: api.loginUrl(base, machineCode, state),
    startedAt: Date.now(), uid: null, name: "", error: "",
  }
  ;(async () => {
    for (let i = 1; i <= 80; i++) {
      if (!addJob || addJob.state !== state) return // 被新一轮取代
      const t = await api.pollLoginToken(base, machineCode, state)
      if (t?.access_token) {
        try {
          const who = api.identityOf(t.access_token)
          if (!who?.uid) throw new Error("token 解析身份失败")
          if (targetUid && who.uid !== targetUid) {
            addJob.status = "failed"
            addJob.error = `扫码登录的是「${who.name || who.uid}」，与要更新的账号不一致，未覆盖（请让本人扫码）`
            return
          }
          let uuid = ""
          let isStar
          try {
            const info = await api.fetchUserinfo(t.access_token, base)
            uuid = info?.uuid || ""
            isStar = info?.isStar
          } catch {}
          upsertAccount(loadPool(), {
            uid: who.uid, name: who.name || t.name || who.uid, uuid,
            access_token: t.access_token,
            refresh_token: t.refresh_token || "",
            base_url: base, isStar,
          })
          addJob.status = "success"
          addJob.uid = who.uid
          addJob.name = who.name || who.uid
          return
        } catch (e) {
          addJob.status = "failed"
          addJob.error = e?.message || "保存账号失败"
          return
        }
      }
      await sleep(3000)
    }
    addJob.status = "failed"
    addJob.error = "登录超时（4 分钟未完成），请重试"
  })()
  return addJob
}

// ---- 从 magpie 收编账号（只读 plugin-auth.json）-------------------------------

export async function importMagpieAccounts() {
  let j
  try {
    j = JSON.parse(readFileSync(MAGPIE_PLUGIN_AUTH, "utf8"))
  } catch {
    return { ok: false, error: "读不到 magpie 登录存储：" + MAGPIE_PLUGIN_AUTH }
  }
  const imported = []
  const skipped = []
  for (const [key, v] of Object.entries(j)) {
    // 只收 costrict / costrict#xxxx；排除本插件历史行（costrict-transfer*）
    if (key !== "costrict" && !key.startsWith("costrict#")) continue
    const token = v?.key
    if (!token) { skipped.push({ key, reason: "无 token" }); continue }
    const who = api.identityOf(token)
    if (!who?.uid) { skipped.push({ key, reason: "token 无法解析身份" }); continue }
    let uuid = ""
    let isStar
    try {
      const info = await api.fetchUserinfo(token, v.metadata?.base_url)
      uuid = info?.uuid || ""
      isStar = info?.isStar
    } catch {}
    // refresh_token 故意不复制：magpie 与面板各自刷新同一个 refresh token 会
    // 互相把对方踢下线（OIDC 轮换）。这类账号只借 magpie 的 access token，
    // 过期后由 refreshWith 回读 magpie 的最新那份。
    upsertAccount(loadPool(), {
      uid: who.uid,
      name: who.name || who.uid,
      uuid,
      access_token: token,
      refresh_token: "",
      tokenSource: "magpie",
      base_url: v.metadata?.base_url || api.resolveBase(),
      isStar,
    })
    imported.push({ key, uid: who.uid, name: who.name || who.uid })
  }
  if (!imported.length) {
    return { ok: false, error: "magpie 里没有找到 costrict 账号（已登录 " + Object.keys(j).length + " 个其它供应商）", imported, skipped }
  }
  return { ok: true, imported, skipped }
}

// ---- 路由 --------------------------------------------------------------------

async function route(req, res, url) {
  const pool = () => loadPool()

  if (req.method === "GET" && (url.pathname === "/" || url.pathname === "/panel.html")) {
    res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" })
    // 令牌只随页面下发：跨源页面读不到响应体，重绑定的 Host 也过不了闸
    return res.end(readFileSync(HTML_FILE, "utf8").replace("__PANEL_TOKEN__", PANEL_TOKEN))
  }

  if (req.method === "GET" && url.pathname === "/api/state") {
    return sendJson(res, 200, await poolState())
  }

  if (req.method === "POST" && url.pathname === "/api/add") {
    const job = startAddAccount()
    openBrowser(job.loginUrl)
    return sendJson(res, 200, { ok: true, loginUrl: job.loginUrl })
  }

  if (req.method === "POST" && url.pathname === "/api/relogin") {
    const { uid } = await readBody(req)
    const a = getAccount(pool(), uid)
    if (!a) return sendJson(res, 404, { ok: false, error: "账号不存在（可能已被移除）" })
    const job = startAddAccount(uid)
    openBrowser(job.loginUrl)
    return sendJson(res, 200, { ok: true, loginUrl: job.loginUrl, targetName: a.name, note: a.note || "" })
  }

  if (req.method === "GET" && url.pathname === "/api/add/status") {
    return sendJson(res, 200, addJob ? { ...addJob, machineCode: undefined } : { status: "idle" })
  }

  if (req.method === "POST" && url.pathname === "/api/import-magpie") {
    return sendJson(res, 200, await importMagpieAccounts())
  }

  if (req.method === "POST" && url.pathname === "/api/import-local") {
    const a = api.localAuth()
    if (!a?.access_token) return sendJson(res, 400, { ok: false, error: "本机未检测到 CoStrict 登录（~/.costrict/share/auth.json）" })
    const who = api.identityOf(a.access_token)
    if (!who?.uid) return sendJson(res, 400, { ok: false, error: "本机 token 无法解析身份" })
    let uuid = ""
    let isStar
    try {
      const info = await api.fetchUserinfo(a.access_token, a.base_url)
      uuid = info?.uuid || ""
      isStar = info?.isStar
    } catch {}
    const acct = upsertAccount(pool(), {
      uid: who.uid, name: who.name || "本机账号", uuid,
      access_token: a.access_token, refresh_token: "",
      base_url: a.base_url || api.resolveBase(), isStar,
    })
    return sendJson(res, 200, { ok: true, uid: acct.uid, name: acct.name })
  }

  if (req.method === "POST" && url.pathname === "/api/refresh") {
    const body = await readBody(req)
    const p = pool()
    const targets = body?.uid ? [getAccount(p, body.uid)].filter(Boolean) : p.accounts
    for (const a of targets) api.invalidateQuota(a.access_token, a.base_url)
    // 有 refresh_token 的账号顺手续期（失败不阻塞）
    for (const a of targets) {
      if (a.refresh_token) {
        const fresh = await api.refreshToken(a.refresh_token, a.base_url).catch(() => null)
        if (fresh) updateTokens(p, a.uid, fresh.access_token, fresh.refresh_token)
      }
    }
    return sendJson(res, 200, await poolState())
  }

  if (req.method === "POST" && url.pathname === "/api/remove") {
    const { uid } = await readBody(req)
    const ok = removeAccount(pool(), uid)
    return sendJson(res, ok ? 200 : 404, { ok })
  }

  if (req.method === "POST" && url.pathname === "/api/primary") {
    const { uid } = await readBody(req)
    const ok = setPrimary(pool(), uid)
    return sendJson(res, ok ? 200 : 404, { ok })
  }

  if (req.method === "POST" && url.pathname === "/api/note") {
    const { uid, note } = await readBody(req)
    const ok = setNote(pool(), uid, note)
    return sendJson(res, ok ? 200 : 404, { ok })
  }



  // 打开官方额度页：不再把 sha256(token) 拼进 URL（它会进浏览器历史与 Referer）
  if (req.method === "GET" && url.pathname === "/api/official") {
    const a = getAccount(pool(), url.searchParams.get("uid"))
    if (!a) return sendJson(res, 404, { ok: false, error: "账号不存在" })
    res.writeHead(302, { Location: api.rootBase(a.base_url) + "/credit/manager/?tab=usage" })
    return res.end()
  }

  return sendJson(res, 404, { ok: false, error: "not found" })
}

// ---- 启动 --------------------------------------------------------------------

export function panelUrl() {
  return server ? `http://127.0.0.1:${port}/` : null
}

export function panelPort() {
  return server ? port : null
}

export async function startPanel() {
  if (server) return { port, url: panelUrl() }
  for (let p = PORT_BASE; p < PORT_BASE + PORT_TRIES; p++) {
    const ok = await new Promise((resolve) => {
      const s = createServer((req, res) => {
        let url
        try {
          // 折叠重复斜杠（如 //），避免 new URL 抛错
          url = new URL(String(req.url || "/").replace(/\/{2,}/g, "/"), "http://127.0.0.1")
        } catch {
          res.writeHead(400); res.end("bad request"); return
        }
        setSecurityHeaders(res)
        if (!guarded(req, res, p)) return
        // 写操作还要带页面拿到的能力令牌，挡掉同源 iframe 之外的一切
        if (req.method !== "GET" && req.method !== "HEAD") {
          if (req.headers["x-panel-token"] !== PANEL_TOKEN)
            return deny(res, 403, "panel token required")
        }
        route(req, res, url).catch((e) => {
          try { sendJson(res, 500, { ok: false, error: e?.message || String(e) }) } catch {}
        })
      })
      s.once("error", () => resolve(false))
      s.listen(p, "127.0.0.1", () => resolve(s))
      s._port = p
    })
    if (ok) {
      server = ok
      port = p
      return { port: p, url: panelUrl() }
    }
  }
  server = null
  port = 0
  return null
}

// 文本兜底面板：端口全部被占时，登录项 error 里展示全池状态
export async function panelFallbackText() {
  const state = await poolState()
  const lines = state.accounts.map((a) => {
    const detail = a.quota_list.map((q) => `${q.amount}@${(q.expiry_date || "").slice(0, 10)}${q.is_expired ? "(过期)" : ""}`).join("，")
    return `${a.name}${a.primary ? "【主】" : ""}：剩余 ${a.remaining}（${detail || "无额度"}）${a.health !== "ok" ? " ⚠" + a.healthNote : ""}`
  })
  return [
    "额度划转面板启动失败（端口 " + PORT_BASE + "~" + (PORT_BASE + PORT_TRIES - 1) + " 被占用）。",
    "当前账号池（pool.json）：" + (lines.length ? "" : "（空）"),
    ...lines,
  ].join("\n")
}

export { POOL_FILE }
