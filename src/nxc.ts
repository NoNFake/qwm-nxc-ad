import fs from "node:fs"
import path from "node:path"

export type Protocol = "smb" | "ldap" | "winrm" | "kerberos"

export interface NxcInput {
  readonly protocol: Protocol
  readonly target: string
  readonly user?: string
  readonly password?: string
  readonly hash?: string
  readonly args?: readonly string[]
}

export interface NxcHost {
  readonly host: string
  readonly hostname: string
  readonly port: number
  readonly protocol: string
  readonly info: string
  readonly signing?: boolean
  readonly domain?: string
  readonly line: string
}

export interface NxcShare {
  readonly host: string
  readonly share: string
  readonly permissions: string
  readonly line: string
}

export interface NxcUser {
  readonly host: string
  readonly user: string
  readonly line: string
}

export interface NxcCredential {
  readonly host: string
  readonly account: string
  readonly pwned: boolean
  readonly line: string
}

export interface NxcParse {
  readonly hosts: NxcHost[]
  readonly shares: NxcShare[]
  readonly users: NxcUser[]
  readonly credentials: NxcCredential[]
  readonly failedLogons: number
}

export type FindingCategory = "service" | "vulnerability" | "credential" | "info"
export type FindingSeverity = "info" | "low" | "medium" | "high" | "critical"

export interface Finding {
  readonly category: FindingCategory
  readonly severity: FindingSeverity
  readonly description: string
  readonly host?: string
  readonly port?: number
  readonly protocol?: string
  readonly service?: string
  readonly evidenceRef?: string
  readonly data?: Record<string, unknown>
  readonly confidence?: "high" | "medium" | "low"
}

export const NXC_TIMEOUT_MS = 300_000

const FLAG_RE = /^-{1,2}[A-Za-z][A-Za-z0-9-]*(=.*)?$/

/** NetExec takes several positional targets, so extra args must be flags only. */
export function invalidArg(args: readonly string[] | undefined): string | undefined {
  return args?.find((arg) => !FLAG_RE.test(arg))
}

/** PATH lookup without a shell; NetExec ships as both nxc and netexec. */
export function findBinary(names: readonly string[], env: NodeJS.ProcessEnv = process.env): string | undefined {
  for (const directory of (env.PATH ?? "").split(path.delimiter)) {
    if (!directory) continue
    for (const name of names) {
      const file = path.join(directory, name)
      try {
        if (fs.statSync(file).isFile()) {
          fs.accessSync(file, fs.constants.X_OK)
          return file
        }
      } catch {}
    }
  }
  return undefined
}

const PREFIX_RE = /^([A-Z][A-Z0-9]*)\s+(\S+)\s+(\d+)\s+(\S+)\s+(.*)$/
const SHARE_RE = /^([A-Z][A-Z0-9]*)\s+(\S+)\s+(\d+)\s+(\S+)\s+(\S+)\s+(READ,WRITE|READ|WRITE)\b/i
const CREDENTIAL_RE = /^(\S+):(\S+)/
const USER_RE = /^[A-Za-z0-9._$-]+(?:\\[A-Za-z0-9._$-]+)?$/

export function buildArgv(input: NxcInput, binary: string, logPath: string): string[] {
  const argv = [binary, input.protocol, input.target]
  if (input.user) argv.push("-u", input.user)
  if (input.hash) argv.push("-H", input.hash)
  else if (input.password !== undefined) argv.push("-p", input.password)
  argv.push("--log", logPath)
  if (input.args?.length) argv.push(...input.args)
  return argv
}

/** Command line without credential material, safe for audit_log. */
export function displayCommand(input: NxcInput, binary: string, logPath: string): string {
  const argv = [binary, input.protocol, input.target]
  if (input.user) argv.push("-u", input.user)
  if (input.hash) argv.push("-H", "***")
  else if (input.password !== undefined) argv.push("-p", "***")
  argv.push("--log", logPath)
  if (input.args?.length) argv.push(...input.args)
  return argv.join(" ")
}

export function parseNxc(raw: string): NxcParse {
  const hosts = new Map<string, NxcHost>()
  const shares = new Map<string, NxcShare>()
  const users = new Map<string, NxcUser>()
  const credentials = new Map<string, NxcCredential>()
  let failedLogons = 0
  let section: "users" | "shares" | undefined

  for (const rawLine of raw.split(/\r?\n/)) {
    const line = rawLine.trimEnd()
    if (!line.trim()) continue

    const share = line.match(SHARE_RE)
    if (share) {
      const key = `${share[2]}|${share[5]}`
      if (!shares.has(key)) {
        shares.set(key, { host: share[2], share: share[5], permissions: share[6].toUpperCase(), line })
      }
      continue
    }

    const match = line.match(PREFIX_RE)
    if (!match) continue
    const protocol = match[1].toLowerCase()
    const host = match[2]
    const port = Number(match[3])
    const hostname = match[4]
    const rest = match[5].trim()

    if (rest.startsWith("[*]")) {
      const message = rest.slice(3).trim()
      if (/enumerat(?:ed|ing).*\busers?/i.test(message)) {
        section = "users"
        continue
      }
      if (/enumerat(?:ed|ing).*shares?/i.test(message)) {
        section = "shares"
        continue
      }

      const key = `${host}|${port}`
      if (!hosts.has(key)) {
        const signing = /signing:(\w+)/i.exec(message)
        const domain = /\(domain:([^)]+)\)/i.exec(message)
        hosts.set(key, {
          host,
          hostname,
          port,
          protocol,
          info: message,
          signing: signing ? signing[1].toLowerCase() === "true" : undefined,
          domain: domain?.[1],
          line,
        })
      }
      continue
    }

    if (rest.startsWith("[+]") || rest.startsWith("[-]")) {
      const message = rest.slice(3).trim()
      const credential = message.match(CREDENTIAL_RE)
      if (rest.startsWith("[+]") && credential) {
        const key = `${host}|${credential[1]}`
        if (!credentials.has(key)) {
          credentials.set(key, {
            host,
            account: credential[1],
            pwned: /\(Pwn3d!\)/i.test(message),
            line,
          })
        }
      } else if (rest.startsWith("[-]") && /STATUS_/.test(message)) {
        failedLogons++
      }
      continue
    }

    if (section === "users" && USER_RE.test(rest)) {
      const key = `${host}|${rest}`
      if (!users.has(key)) users.set(key, { host, user: rest, line })
    }
  }

  return {
    hosts: [...hosts.values()],
    shares: [...shares.values()],
    users: [...users.values()],
    credentials: [...credentials.values()],
    failedLogons,
  }
}

export function toFindings(parsed: NxcParse): Finding[] {
  const findings: Finding[] = []
  for (const host of parsed.hosts) {
    findings.push({
      category: "service",
      severity: "info",
      host: host.host,
      port: host.port,
      protocol: host.protocol,
      service: host.hostname,
      description: `${host.protocol.toUpperCase()} ${host.host}:${host.port} ${host.hostname}${host.domain ? ` (${host.domain})` : ""}`,
      evidenceRef: host.line,
      data: { hostname: host.hostname, domain: host.domain, info: host.info },
    })
    if (host.protocol === "smb" && host.signing === false) {
      findings.push({
        category: "vulnerability",
        severity: "medium",
        host: host.host,
        port: host.port,
        protocol: host.protocol,
        description: `SMB signing disabled on ${host.host} (${host.hostname}) - NTLM relay target`,
        evidenceRef: host.line,
        confidence: "high",
        data: { signing: false },
      })
    }
  }

  for (const share of parsed.shares) {
    const writable = share.permissions.includes("WRITE")
    findings.push({
      category: writable ? "vulnerability" : "service",
      severity: writable ? "medium" : "info",
      host: share.host,
      protocol: "smb",
      description: `SMB share ${share.share} on ${share.host} is ${share.permissions.toLowerCase()}`,
      evidenceRef: share.line,
      data: { share: share.share, permissions: share.permissions },
    })
  }

  for (const user of parsed.users) {
    findings.push({
      category: "info",
      severity: "info",
      host: user.host,
      description: `Domain user ${user.user} on ${user.host}`,
      evidenceRef: user.line,
      data: { user: user.user },
    })
  }

  for (const credential of parsed.credentials) {
    findings.push({
      category: "credential",
      severity: credential.pwned ? "critical" : "high",
      host: credential.host,
      description: credential.pwned
        ? `Admin access verified (Pwn3d!) on ${credential.host} with account ${credential.account}`
        : `Valid credentials on ${credential.host} for account ${credential.account}`,
      evidenceRef: redactCredential(credential.line),
      confidence: "high",
      data: { account: credential.account, pwned: credential.pwned },
    })
  }

  const seen = new Set<string>()
  return findings.filter((finding) => {
    const key = `${finding.category}|${finding.description}|${finding.host ?? ""}|${finding.port ?? ""}`
    if (seen.has(key)) return false
    seen.add(key)
    return true
  })
}

export function summarize(input: NxcInput, parsed: NxcParse, findings: number): string {
  const unsigned = parsed.hosts.filter((host) => host.protocol === "smb" && host.signing === false)
  const writable = parsed.shares.filter((share) => share.permissions.includes("WRITE"))
  const pwned = parsed.credentials.filter((credential) => credential.pwned)
  const lines = [
    `nxc ${input.protocol} ${input.target}: ${parsed.hosts.length} hosts, ${unsigned.length} without SMB signing, ` +
      `${parsed.shares.length} shares (${writable.length} writable), ${parsed.users.length} users, ` +
      `${parsed.credentials.length} valid creds (${pwned.length} Pwn3d), ${parsed.failedLogons} failed logons, ` +
      `${findings} findings`,
  ]

  if (unsigned.length) {
    lines.push(`unsigned: ${list(unsigned.map((host) => `${host.host} (${host.hostname})`))}`)
  }
  if (writable.length) {
    lines.push(`writable shares: ${list(writable.map((share) => `${share.host} ${share.share} (${share.permissions})`))}`)
  }
  if (parsed.credentials.length) {
    lines.push(
      `valid creds: ${list(
        parsed.credentials.map(
          (credential) => `${credential.host} ${credential.account}${credential.pwned ? " (Pwn3d!)" : ""}`,
        ),
      )}`,
    )
  }
  return lines.join("\n")
}

function list(items: readonly string[], limit = 15): string {
  const shown = items.slice(0, limit).join(", ")
  return items.length > limit ? `${shown} (+${items.length - limit} more)` : shown
}

function redactCredential(line: string): string {
  return line.replace(/(\[\+\]\s+\S+?:)\S+/, "$1***")
}

export interface NxcRun {
  readonly raw: string
  readonly stderr: string
  readonly exitCode: number
  readonly timedOut: boolean
}

export async function runNxc(binary: string, input: NxcInput, logPath: string): Promise<NxcRun> {
  const controller = new AbortController()
  const timer = setTimeout(() => controller.abort(), NXC_TIMEOUT_MS)
  try {
    const proc = Bun.spawn(buildArgv(input, binary, logPath), {
      stdout: "pipe",
      stderr: "pipe",
      signal: controller.signal,
    })
    const [stdout, stderr, exitCode] = await Promise.all([
      new Response(proc.stdout).text(),
      new Response(proc.stderr).text(),
      proc.exited,
    ])
    const timedOut = controller.signal.aborted
    const log = fs.existsSync(logPath) ? fs.readFileSync(logPath, "utf8") : ""
    return { raw: stdout || log, stderr, exitCode, timedOut }
  } finally {
    clearTimeout(timer)
  }
}
