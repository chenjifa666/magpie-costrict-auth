#!/usr/bin/env node
// 提交前扫描暂存区，挡住"不小心把凭据提交上去"。
// 用法：git 钩子自动调用；也可手动 node scripts/check-secrets.mjs
// 确实要提交的误报：SKIP_SECRET_CHECK=1 git commit ...

import { execFileSync } from "node:child_process"
import { readFileSync } from "node:fs"

const RULES = [
  { name: "SSH/OpenPGP 私钥", re: /-----BEGIN (OPENSSH|RSA|EC|DSA|PGP) PRIVATE KEY-----/ },
  { name: "GitHub classic token", re: /\bghp_[A-Za-z0-9]{36}\b/ },
  { name: "GitHub fine-grained token", re: /\bgithub_pat_[A-Za-z0-9_]{22,}\b/ },
  { name: "GitHub OAuth token", re: /\bgh[ousr]_[A-Za-z0-9]{36}\b/ },
  { name: "Google refresh token", re: /\b1\/\/[A-Za-z0-9_-]{28,}\b/ },
  { name: "AWS Access Key", re: /\bAKIA[0-9A-Z]{16}\b/ },
  { name: "OpenAI / 兼容 key", re: /\bsk-[A-Za-z0-9_-]{32,}\b/ },
  { name: "Slack token", re: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/ },
  { name: "JWT（可能是真 token）", re: /\beyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{40,}\.[A-Za-z0-9_-]{20,}\b/ },
]

if (process.env.SKIP_SECRET_CHECK === "1") {
  console.log("[check-secrets] 已按 SKIP_SECRET_CHECK=1 跳过")
  process.exit(0)
}

const staged = execFileSync("git", ["diff", "--cached", "--name-only", "--diff-filter=ACMR"], {
  encoding: "utf8",
}).split("\n").map((s) => s.trim()).filter(Boolean)

const hits = []
for (const file of staged) {
  let text = ""
  try { text = readFileSync(file, "utf8") } catch { continue }  // 二进制/删除文件跳过
  for (const rule of RULES) {
    const m = rule.re.exec(text)
    if (m) {
      const line = text.slice(0, m.index).split("\n").length
      hits.push({ file, line, rule: rule.name, sample: m[0].slice(0, 12) + "…" })
    }
  }
}

if (hits.length) {
  console.error("\n✗ 提交被拦下：暂存区里有疑似凭据\n")
  for (const h of hits) console.error("  " + h.file + ":" + h.line + "  [" + h.rule + "] " + h.sample)
  console.error("\n处理方式：")
  console.error("  1. 把凭据从文件里删掉（放环境变量或本机配置），再 git add")
  console.error("  2. 确认是测试假数据：SKIP_SECRET_CHECK=1 git commit ...")
  console.error("  3. 已经提交过：用 git filter-repo 清理历史并立即吊销该凭据\n")
  process.exit(1)
}
process.exit(0)
