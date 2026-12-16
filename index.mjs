// OpenCode / magpie provider plugin: CoStrict
//
// 两种登录方式：
//   1. 浏览器扫码（OIDC plugin login）—— 与 CoStrict VSCode 扩展同一流程
//   2. 本机已登录凭据（读 ~/.costrict/share/auth.json，只读）
//
// 端点契约与实现都集中在 api.mjs（本文件只做插件装配），避免同一逻辑
// 存在两份实现而各自漂移。
import { startPanel, openBrowser, panelFallbackText } from "./panel.mjs"
import { readConfig, writeConfig } from "./pool.mjs"
import {
  API_VERSION, DEFAULT_BASE, AUTH_FILE, MODELS,
  chatBase, directFetch, rootBase,
  identityOf, identityFields, localAuth,
  fetchQuotaRaw, tokenAlive, liveModels,
  getMachineCode, generateState, joinUrl, oidcBase, quotaWindow,
  normalizeBase, resolveBase, NO_BASE_HINT,
} from "./api.mjs"

const ID = "costrict"
const NAME = "CoStrict"
const NPM = "@ai-sdk/openai-compatible"

// 多账号面板是作者自用的东西，普通用户用不上：
// 默认既不启动本地面板服务，也不显示登录入口。设 COSTRICT_PANEL=1 才打开。
// 用函数而不是常量，方便测试里改了环境变量再生效。
const panelEnabled = () => process.env.COSTRICT_PANEL === "1"

// 服务器地址解析与提示文案统一在 api.mjs（resolveBase / NO_BASE_HINT），
// 面板与本插件共用同一份，避免两处实现各自漂移。


// ---- 额度窗口缓存（magpie 的 usage 契约：5 分钟、按 base|token 分键）--------
// api.mjs 已有一层 60 秒的原始额度缓存，这里在它之上做「窗口整形 + 5 分钟」，
// 两者职责不同：api 层保证不重复打接口，这一层保证 magpie 刷新不抖动。

const QUOTA_FRESH_MS = 5 * 60 * 1000
const QUOTA_RETRY_MS = 60 * 1000
const quotaCaches = new Map() // "base|token" -> { at, value, asking, failed }

function quotaCacheOf(token, base) {
  const key = rootBase(base) + "|" + String(token || "")
  let c = quotaCaches.get(key)
  if (!c) {
    c = { at: 0, value: null, asking: null, failed: 0 }
    quotaCaches.set(key, c)
  }
  return c
}

async function quotaOf(token, base) {
  const cache = quotaCacheOf(token, base)
  const now = Date.now()
  if (cache.value && now - cache.at < QUOTA_FRESH_MS) return cache.value
  if (cache.failed && now - cache.failed < QUOTA_RETRY_MS) return cache.value ?? { plan: "CoStrict", windows: [] }
  cache.asking ??= (async () => {
    try {
      const q = await fetchQuotaRaw(token, base)
      const out = quotaWindow(q) ?? { plan: "CoStrict", windows: [] }
      cache.value = out
      cache.at = Date.now()
      cache.failed = 0
      return out
    } catch (e) {
      cache.failed = Date.now()
      if (e?.status === 401) throw e
      return cache.value ?? { plan: "CoStrict", windows: [], error: e?.message }
    } finally {
      cache.asking = null
    }
  })()
  return cache.asking
}

// ---- 登录：本机凭据 ---------------------------------------------------------

function localSignInResult() {
  const a = localAuth()
  if (!a?.access_token) {
    return {
      type: "failed",
      error: "本机没有找到 CoStrict 登录信息（" + AUTH_FILE + "）。" +
        "请改用「CoStrict (browser sign-in)」登录，它会让你填写服务器地址。",
    }
  }
  const localBase = normalizeBase(a.base_url)
  if (localBase) writeConfig({ base_url: localBase })
  return {
    type: "success",
    provider: ID,
    key: a.access_token,
    ...identityFields(a.access_token),
    metadata: {
      name: a.name || "CoStrict",
      base_url: a.base_url || "",
      source: "local",
    },
  }
}

// ---- 登录：浏览器扫码（OIDC plugin login）------------------------------------
// 流程（与 CoStrict VSCode 扩展一致）：
//   1. 生成随机 state + machine_code
//   2. 打开 {base}/oidc-auth/api/v1/plugin/login
//   3. 每 3 秒轮询 /plugin/login/token
//   4. 拿到 access_token + refresh_token 即完成

function browserSignIn(inputs = {}) {
  // 用户在 magpie 登录对话框里填的地址优先；填了就记住
  const typed = normalizeBase(inputs?.base_url)
  const base = typed || resolveBase()
  if (!base) return { type: "failed", error: NO_BASE_HINT }
  if (typed) writeConfig({ base_url: base })

  const state = generateState()
  const machineCode = getMachineCode()

  let loginUrl
  try {
    loginUrl = new URL(joinUrl(oidcBase(base), "/plugin/login"))
  } catch {
    return { type: "failed", error: "服务器地址格式不对：「" + base + "」。请填写 http(s):// 开头的完整地址" }
  }
  loginUrl.searchParams.set("machine_code", machineCode)
  loginUrl.searchParams.set("state", state)
  loginUrl.searchParams.set("provider", "casdoor")
  loginUrl.searchParams.set("plugin_version", API_VERSION)
  loginUrl.searchParams.set("vscode_version", "1.95.0")
  loginUrl.searchParams.set("uri_scheme", "vscode")

  const POLL_MS = 3000
  const MAX_TRIES = 80
  let over = false
  let settle
  const done = new Promise((r) => (settle = r))
  const finish = (result) => {
    if (over) return
    over = true
    settle(result)
  }

  // parseToken handles multiple possible response shapes
  function parseToken(body) {
    if (!body) return null
    // shape 1: {data: {access_token, refresh_token, state}}
    const d = body.data
    if (d && typeof d === "object" && d.access_token) return d
    // shape 2: {access_token, refresh_token, state} (top level)
    if (body.access_token) return body
    // shape 3: {data: {tokens: {access_token, ...}, state}}
    if (d?.tokens?.access_token) return { ...d.tokens, state: d.state ?? body.state }
    return null
  }

  const poll = async (attempt) => {
    if (over) return
    if (attempt > MAX_TRIES) {
      finish({ type: "failed", error: "Login timed out after 4 minutes. Please try again." })
      return
    }
    try {
      const tokenUrl = new URL(joinUrl(oidcBase(base), "/plugin/login/token"))
      tokenUrl.searchParams.set("machine_code", machineCode)
      tokenUrl.searchParams.set("state", state)
      tokenUrl.searchParams.set("provider", "casdoor")
      tokenUrl.searchParams.set("plugin_version", API_VERSION)
      tokenUrl.searchParams.set("vscode_version", "1.95.0")
      tokenUrl.searchParams.set("uri_scheme", "vscode")
      const res = await directFetch(tokenUrl.toString(), {
        method: "GET",
        signal: AbortSignal.timeout(15000),
      })
      if (res.ok) {
        const body = await res.json()
        const t = parseToken(body)
        if (t?.access_token) {
          // verify state if the server echoes it back
          if (t.state && t.state !== state) {
            // state mismatch — keep polling (maybe another login in progress)
          } else {
            const meta = { source: "browser", base_url: base, state, machine_code: machineCode }
            if (t.refresh_token) meta.refresh_token = t.refresh_token
            if (t.name) meta.name = t.name
            if (t.user_id) meta.user_id = t.user_id
            if (t.machine_id) meta.machine_id = t.machine_id
            finish({ type: "success", provider: ID, key: t.access_token, ...identityFields(t.access_token), metadata: meta })
            return
          }
        }
      }
    } catch {
      // network error — keep polling
    }
    setTimeout(() => poll(attempt + 1), POLL_MS)
  }

  poll(1)

  return {
    url: loginUrl.toString(),
    instructions: "Open the link in your browser and sign in to CoStrict (scan QR code if prompted). This window will update automatically.",
    method: "auto",
    callback: () => done,
  }
}
// ---- 插件定义 ---------------------------------------------------------------

export const CoStrictPlugin = async () => {
  // 只有显式开启时才起面板（默认 127.0.0.1:17741，端口占用自动顺延）
  const panelInfo = panelEnabled() ? await startPanel().catch(() => null) : null

  return {
    config: async (cfg) => {
      cfg.provider ??= {}
      cfg.provider[ID] ??= {}
      const p = cfg.provider[ID]
      p.name ??= NAME
      p.npm ??= NPM
      const base = resolveBase()
      if (base && !p.api) p.api = chatBase(base)
      p.models = { ...MODELS, ...(p.models ?? {}) }
    },

    auth: {
      provider: ID,
      icon: "https://costrict.ai/favicon.png",
      methods: [
        {
          type: "oauth",
          label: "CoStrict (browser sign-in)",
          // 第一次用时没有地址，magpie 会在登录对话框里问一次；填过就记住、不再问
          prompts: [
            {
              key: "base_url",
              type: "text",
              message: "CoStrict 服务器地址（首次使用需填写，例如公司内部的 CoStrict 地址）",
              placeholder: "https://your-costrict-host",
              condition: () => !resolveBase(),
              validate: (v) => (normalizeBase(v) ? null : "请填写 http(s):// 开头的服务器地址"),
            },
          ],
          authorize: (inputs) => browserSignIn(inputs),
        },
        {
          // 地址填错了 / 换环境了：这个入口强制问一遍，覆盖已存的地址
          type: "oauth",
          label: "CoStrict（修改服务器地址）",
          prompts: [
            {
              key: "base_url",
              type: "text",
              message: "新的 CoStrict 服务器地址",
              placeholder: "https://your-costrict-host",
              validate: (v) => (normalizeBase(v) ? null : "请填写 http(s):// 开头的服务器地址"),
            },
          ],
          authorize: (inputs) => browserSignIn(inputs),
        },
        {
          type: "oauth",
          label: "CoStrict desktop sign-in (local)",
          authorize: async () => ({
            url: "",
            instructions: "Uses the account CoStrict is signed in to (local auth.json).",
            method: "auto",
            callback: async () => localSignInResult(),
          }),
        },
        // 本地面板入口：默认隐藏，COSTRICT_PANEL=1 才出现
        ...(panelEnabled()
          ? [{
              type: "oauth",
              label: "打开账号池面板（多账号额度）",
              authorize: async () => {
                const info = panelInfo ?? (await startPanel().catch(() => null))
                if (!info) return { type: "failed", error: await panelFallbackText() }
                openBrowser(info.url)
                return {
                  url: info.url,
                  instructions: "面板地址 " + info.url + "（已尝试用默认浏览器打开）。",
                  method: "auto",
                  callback: async () => ({
                    type: "failed",
                    error: "账号池面板：" + info.url + "（此入口只打开面板，不改变登录状态）",
                  }),
                }
              },
            }]
          : []),
      ],

      async loader(getAuth) {
        const auth = await getAuth()
        if (!auth?.key) return {}
        const base = rootBase(auth.metadata?.base_url) || resolveBase()
        if (!base) {
          throw new Error("未配置 CoStrict 地址：请设置环境变量 COSTRICT_BASE_URL，或用本机 auth.json 登录一次")
        }
        return {
          baseURL: chatBase(base),
          apiKey: auth.key,
          async fetch(input, init) {
            const headers = new Headers(init?.headers)
            headers.set("authorization", "Bearer " + auth.key)
            headers.set("X-Costrict-Version", API_VERSION)
            return directFetch(input, { ...init, headers })
          },
        }
      },

      async usage(getAuth) {
        const auth = await getAuth()
        if (!auth?.key) return { error: "not signed in", windows: [] }
        const user = identityOf(auth.key)?.name || ""
        const out = await quotaOf(auth.key, auth.metadata?.base_url)
        if (out.windows?.length) return user ? { ...out, user } : out
        // 没有窗口：死 token 也会返回全零额度，与「没额度」无法区分，
        // 再问一次用户信息接口来分辨。
        const alive = await tokenAlive(auth.key, auth.metadata?.base_url)
        if (!alive) {
          return { error: "CoStrict 登录已失效（token 无效），请重新登录", windows: [], ...(user ? { user } : {}) }
        }
        return user ? { ...out, user } : out
      },

      async refresh(getAuth) {
        const auth = await getAuth()
        const rt = auth?.metadata?.refresh_token
        if (!rt) return auth
        try {
          const base = rootBase(auth.metadata?.base_url) || resolveBase()
          const res = await directFetch(joinUrl(oidcBase({ base_url: base }), "/plugin/login/token"), {
            method: "POST",
            headers: { "Content-Type": "application/json", "X-Costrict-Version": API_VERSION },
            body: JSON.stringify({ refresh_token: rt }),
            signal: AbortSignal.timeout(15000),
          })
          if (!res.ok) return auth
          const d = (await res.json())?.data
          if (d?.access_token) {
            return {
              ...auth,
              ...identityFields(d.access_token),
              key: d.access_token,
              metadata: { ...auth.metadata, refresh_token: d.refresh_token || rt },
            }
          }
          return auth
        } catch {
          return auth
        }
      },
    },

    provider: {
      id: ID,
      async models(provider, { auth } = {}) {
        const token = auth?.key || localAuth()?.access_token
        const base = auth?.metadata?.base_url || localAuth()?.base_url || resolveBase()
        if (!token || !base) return provider.models
        return liveModels(token, base, provider.models)
      },
    },
  }
}

export const _internal = {
  ID, NAME, resolveBase, quotaOf, quotaCacheOf,
  localSignInResult, browserSignIn,
  QUOTA_FRESH_MS, QUOTA_RETRY_MS,
}
