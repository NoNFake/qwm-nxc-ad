import fs from "node:fs"
import os from "node:os"
import path from "node:path"

export interface Scope {
  readonly domains: readonly string[]
  readonly cidrs: readonly string[]
}

export interface Settings {
  readonly enabled: boolean
  readonly scope: Scope
  readonly evidenceDir: string
  readonly configPath?: string
}

export interface Check {
  readonly allowed: boolean
  readonly reason: string
}

const CONFIG_NAMES = ["fuckcode.jsonc", "fuckcode.json", "opencode.jsonc", "opencode.json"]

export function configDirectory(env: NodeJS.ProcessEnv = process.env, home = os.homedir()) {
  return env.OPENCODE_CONFIG_DIR || path.join(env.XDG_CONFIG_HOME || path.join(home, ".config"), "fuckcode")
}

function findConfig(directory: string): string | undefined {
  return CONFIG_NAMES.map((name) => path.join(directory, name)).find((file) => fs.existsSync(file))
}

function configChain(input: { configDir?: string; home?: string; env?: NodeJS.ProcessEnv; projectDir?: string }): string[] {
  const env = input.env ?? process.env
  const home = input.home ?? os.homedir()
  const dirs = [input.configDir ?? configDirectory(env, home)]
  if (input.projectDir) {
    let current = path.resolve(input.projectDir)
    const chain: string[] = []
    for (;;) {
      chain.push(current)
      const parent = path.dirname(current)
      if (parent === current) break
      current = parent
    }
    for (const dir of chain.reverse()) if (!dirs.includes(dir)) dirs.push(dir)
  }
  return dirs
}

/** Reads pentest.enabled / pentest.scope from the global config and project configs. */
export function loadSettings(
  input: { configDir?: string; home?: string; env?: NodeJS.ProcessEnv; projectDir?: string } = {},
): Settings {
  const env = input.env ?? process.env
  const home = input.home ?? os.homedir()
  let enabled = false
  let domains: string[] = []
  let cidrs: string[] = []
  let evidenceDir = path.join(env.OPENCODE_TEST_HOME ?? home, ".fuckcode", "pentest-evidence")
  let configPath: string | undefined

  for (const directory of configChain(input)) {
    const file = findConfig(directory)
    if (!file) continue
    configPath = file
    let parsed: unknown
    try {
      parsed = Bun.JSONC.parse(fs.readFileSync(file, "utf8"))
    } catch (error) {
      throw new Error(`cannot parse ${file}: ${error instanceof Error ? error.message : String(error)}`)
    }
    const value = parsed && typeof parsed === "object" ? (parsed as Record<string, unknown>).pentest : undefined
    if (!value || typeof value !== "object") continue
    const pentest = value as Record<string, unknown>
    if (typeof pentest.enabled === "boolean") enabled = pentest.enabled
    if (pentest.scope !== undefined && typeof pentest.scope === "object") {
      const rawScope = pentest.scope as Record<string, unknown>
      domains = strings(rawScope.domains)
        .map((domain) => domain.trim().toLowerCase().replace(/\.$/, ""))
        .filter(Boolean)
      cidrs = strings(rawScope.cidrs).filter((cidr) => parseCidr(cidr) !== undefined)
    }
    if (typeof pentest.evidenceDir === "string" && pentest.evidenceDir.trim()) {
      evidenceDir = path.resolve(pentest.evidenceDir)
    }
  }

  return { enabled, scope: { domains, cidrs }, evidenceDir, configPath }
}

function strings(value: unknown): string[] {
  return Array.isArray(value) ? value.filter((item): item is string => typeof item === "string") : []
}

interface Cidr {
  readonly network: number
  readonly prefix: number
}

function ipToInt(ip: string): number | undefined {
  const parts = ip.split(".")
  if (parts.length !== 4) return undefined
  let value = 0
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return undefined
    const octet = Number(part)
    if (octet > 255) return undefined
    value = (value << 8) | octet
  }
  return value >>> 0
}

function mask(prefix: number): number {
  return prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0
}

function parseCidr(value: string): Cidr | undefined {
  const [ip, rawPrefix, ...rest] = value.trim().split("/")
  if (rest.length || rawPrefix === undefined || !/^\d{1,2}$/.test(rawPrefix)) return undefined
  const network = ipToInt(ip)
  const prefix = Number(rawPrefix)
  if (network === undefined || prefix > 32) return undefined
  return { network, prefix }
}

function inCidr(ip: string, cidr: Cidr): boolean {
  const address = ipToInt(ip)
  if (address === undefined) return false
  const m = mask(cidr.prefix)
  return (address & m) === (cidr.network & m)
}

function contains(inner: Cidr, outer: Cidr): boolean {
  if (inner.prefix < outer.prefix) return false
  const m = mask(outer.prefix)
  return (inner.network & m) === (outer.network & m)
}

const HOSTNAME = /^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$/

export function checkTarget(scope: Scope, target: string): Check {
  const normalized = target.trim().replace(/\.$/, "")
  if (!normalized) return { allowed: false, reason: "target is empty" }
  if (normalized.startsWith("-")) return { allowed: false, reason: "target must not start with '-'" }
  if (/\s/.test(normalized)) return { allowed: false, reason: "target must be a single host or CIDR" }

  if (normalized.includes("/")) {
    const inner = parseCidr(normalized)
    if (!inner) return { allowed: false, reason: `invalid CIDR: ${normalized}` }
    const match = scope.cidrs.find((cidr) => {
      const outer = parseCidr(cidr)
      return outer !== undefined && contains(inner, outer)
    })
    return match
      ? { allowed: true, reason: `inside scoped cidr ${match}` }
      : { allowed: false, reason: `${normalized} is outside pentest.scope.cidrs` }
  }

  if (ipToInt(normalized) !== undefined) {
    const match = scope.cidrs.find((cidr) => {
      const outer = parseCidr(cidr)
      return outer !== undefined && inCidr(normalized, outer)
    })
    return match
      ? { allowed: true, reason: `inside scoped cidr ${match}` }
      : { allowed: false, reason: `${normalized} is outside pentest.scope.cidrs` }
  }

  if (!HOSTNAME.test(normalized)) return { allowed: false, reason: `invalid target: ${normalized}` }
  const match = scope.domains.find((domain) => {
    const base = domain.startsWith("*.") ? domain.slice(2) : domain
    return normalized === base || normalized.endsWith("." + base)
  })
  return match
    ? { allowed: true, reason: `inside scoped domain ${match}` }
    : { allowed: false, reason: `${normalized} is outside pentest.scope.domains` }
}
