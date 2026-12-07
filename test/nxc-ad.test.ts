import { Database } from "bun:sqlite"
import { afterAll, describe, expect, test } from "bun:test"
import fs from "node:fs"
import os from "node:os"
import path from "node:path"
import { writeEvidence } from "../src/evidence"
import { displayCommand, invalidArg, parseNxc, summarize, toFindings } from "../src/nxc"
import { checkTarget, loadSettings } from "../src/scope"

const SAMPLE = `
SMB         10.10.0.5      445    DC01             [*] Windows Server 2019 Build 17763 x64 (name:DC01) (domain:corp.local) (signing:False) (SMBv1:False)
SMB         10.10.0.5      445    DC01             [+] corp.local\\Administrator:Passw0rd! (Pwn3d!)
SMB         10.10.0.6      445    FS01             [*] Windows Server 2019 Build 17763 x64 (name:FS01) (domain:corp.local) (signing:True)
SMB         10.10.0.6      445    FS01             [-] corp.local\\Administrator:Passw0rd! STATUS_LOGON_FAILURE
SMB         10.10.0.5      445    DC01             [*] Enumerated shares
SMB         10.10.0.5      445    DC01             Share           Permissions     Remark
SMB         10.10.0.5      445    DC01             -----           -----------     ------
SMB         10.10.0.5      445    DC01             ADMIN$          READ            Remote Admin
SMB         10.10.0.5      445    DC01             C$              READ,WRITE      Default share
SMB         10.10.0.5      445    DC01             [*] Enumerated domain user(s)
SMB         10.10.0.5      445    DC01             CORP\\alice
SMB         10.10.0.5      445    DC01             CORP\\bob
`

describe("parseNxc", () => {
  const parsed = parseNxc(SAMPLE)

  test("collects hosts, signing and domain", () => {
    expect(parsed.hosts).toHaveLength(2)
    expect(parsed.hosts[0]).toMatchObject({
      host: "10.10.0.5",
      hostname: "DC01",
      port: 445,
      signing: false,
      domain: "corp.local",
    })
    expect(parsed.hosts[1].signing).toBe(true)
  })

  test("collects shares with permissions", () => {
    expect(parsed.shares.map((share) => [share.share, share.permissions])).toEqual([
      ["ADMIN$", "READ"],
      ["C$", "READ,WRITE"],
    ])
  })

  test("collects users, credentials and failures", () => {
    expect(parsed.users.map((user) => user.user)).toEqual(["CORP\\alice", "CORP\\bob"])
    expect(parsed.credentials).toHaveLength(1)
    expect(parsed.credentials[0]).toMatchObject({ account: "corp.local\\Administrator", pwned: true })
    expect(parsed.failedLogons).toBe(1)
  })

  test("maps findings without passwords", () => {
    const findings = toFindings(parsed)
    const critical = findings.find((finding) => finding.severity === "critical")
    expect(critical?.category).toBe("credential")
    expect(JSON.stringify(findings)).not.toContain("Passw0rd")
    expect(findings.some((finding) => finding.description.includes("SMB signing disabled"))).toBe(true)
    expect(findings.some((finding) => finding.description.includes("C$") && finding.severity === "medium")).toBe(true)
    expect(summarize({ protocol: "smb", target: "10.10.0.0/24" }, parsed, findings.length)).toContain("1 Pwn3d")
  })

  test("redacts credentials from the audit command", () => {
    const command = displayCommand(
      { protocol: "smb", target: "10.10.0.5", user: "Administrator", password: "Passw0rd!" },
      "nxc",
      "/tmp/nxc.log",
    )
    expect(command).not.toContain("Passw0rd")
    expect(command).toContain("-p ***")
  })
})

describe("checkTarget", () => {
  const scope = { domains: ["corp.local"], cidrs: ["10.10.0.0/24"] }

  test("accepts addresses and subnets inside scope", () => {
    expect(checkTarget(scope, "10.10.0.5").allowed).toBe(true)
    expect(checkTarget(scope, "10.10.0.0/24").allowed).toBe(true)
    expect(checkTarget(scope, "10.10.0.0/25").allowed).toBe(true)
    expect(checkTarget(scope, "dc01.corp.local").allowed).toBe(true)
  })

  test("rejects addresses and subnets outside scope", () => {
    expect(checkTarget(scope, "10.10.1.5").allowed).toBe(false)
    expect(checkTarget(scope, "10.10.0.0/16").allowed).toBe(false)
    expect(checkTarget(scope, "10.0.0.0/8").allowed).toBe(false)
    expect(checkTarget(scope, "evil.example.com").allowed).toBe(false)
    expect(checkTarget(scope, "notcorp.local").allowed).toBe(false)
    expect(checkTarget(scope, "-10.10.0.5").allowed).toBe(false)
  })

  test("rejects everything when scope is empty", () => {
    expect(checkTarget({ domains: [], cidrs: [] }, "10.10.0.5").allowed).toBe(false)
  })
})

describe("invalidArg", () => {
  test("allows flags and rejects positional targets", () => {
    expect(invalidArg(["--shares", "--users", "-Mlsassy", "--gen-relay-list=/tmp/r.txt"])).toBeUndefined()
    expect(invalidArg(["10.20.0.0/24"])).toBe("10.20.0.0/24")
    expect(invalidArg(["-p", "Passw0rd"])).toBe("Passw0rd")
  })
})

const directory = fs.mkdtempSync(path.join(os.tmpdir(), "nxc-ad-test-"))

afterAll(() => fs.rmSync(directory, { recursive: true, force: true }))

describe("loadSettings", () => {
  test("reads JSONC, scope and evidenceDir", () => {
    fs.writeFileSync(
      path.join(directory, "fuckcode.jsonc"),
      `{
        // internal engagement
        "pentest": {
          "enabled": true,
          "evidenceDir": "${directory}/evidence",
          "scope": { "domains": ["corp.local"], "cidrs": ["10.10.0.0/24"], },
        },
      }`,
    )
    const settings = loadSettings({ configDir: directory, home: directory })
    expect(settings.enabled).toBe(true)
    expect(settings.scope).toEqual({ domains: ["corp.local"], cidrs: ["10.10.0.0/24"] })
    expect(settings.evidenceDir).toBe(path.join(directory, "evidence"))
  })

  test("stays disabled without a config", () => {
    const settings = loadSettings({ configDir: path.join(directory, "missing"), home: directory })
    expect(settings.enabled).toBe(false)
    expect(settings.scope).toEqual({ domains: [], cidrs: [] })
  })

  test("project config overrides the global scope", () => {
    const globalDir = fs.mkdtempSync(path.join(os.tmpdir(), "nxc-global-"))
    const projectDir = fs.mkdtempSync(path.join(os.tmpdir(), "nxc-project-"))
    try {
      fs.writeFileSync(
        path.join(globalDir, "fuckcode.jsonc"),
        `{ "pentest": { "enabled": true, "scope": { "domains": ["corp.local"], "cidrs": ["10.10.0.0/24"] } } }`,
      )
      fs.writeFileSync(
        path.join(projectDir, "fuckcode.jsonc"),
        `{ "pentest": { "enabled": true, "scope": { "domains": [], "cidrs": ["127.0.0.0/8"] }, "evidenceDir": "${projectDir}/evidence" } }`,
      )
      const settings = loadSettings({ configDir: globalDir, home: globalDir, projectDir })
      expect(settings.scope).toEqual({ domains: [], cidrs: ["127.0.0.0/8"] })
      expect(settings.evidenceDir).toBe(path.join(projectDir, "evidence"))
    } finally {
      fs.rmSync(globalDir, { recursive: true, force: true })
      fs.rmSync(projectDir, { recursive: true, force: true })
    }
  })
})

describe("writeEvidence", () => {
  test("writes audit_log and findings into evidence.db", () => {
    const evidenceDir = path.join(directory, "db")
    const parsed = parseNxc(SAMPLE)
    const findings = toFindings(parsed)
    const id = writeEvidence({
      evidenceDir,
      toolName: "nxc",
      command: "nxc smb 10.10.0.0/24 -p ***",
      summary: "test",
      rawOutput: SAMPLE,
      findings,
    })

    expect(fs.existsSync(path.join(evidenceDir, `${id}.log`))).toBe(true)
    const db = new Database(path.join(evidenceDir, "evidence.db"))
    try {
      const audit = db.query("SELECT * FROM audit_log WHERE id = ?").get(id) as Record<string, unknown>
      expect(audit.tool_name).toBe("nxc")
      expect(audit.command).not.toContain("Passw0rd")
      const rows = db.query("SELECT category, severity, description FROM findings WHERE audit_log_id = ?").all(id) as Array<{
        category: string
        severity: string
        description: string
      }>
      expect(rows.length).toBe(findings.length)
      expect(rows.some((row) => row.severity === "critical")).toBe(true)
    } finally {
      db.close()
    }
  })
})
