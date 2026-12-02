import { Database } from "bun:sqlite"
import { afterAll, beforeAll, describe, expect, test } from "bun:test"
import { Effect } from "effect"
import fs from "node:fs"
import os from "node:os"
import path from "node:path"
import plugin from "../src/index"

const directory = fs.mkdtempSync(path.join(os.tmpdir(), "nxc-ad-plugin-"))
const binDirectory = path.join(directory, "bin")
const evidenceDirectory = path.join(directory, "evidence")
const previousPath = process.env.PATH
const previousConfig = process.env.OPENCODE_CONFIG_DIR
let tool: any

const NXC_OUTPUT = [
  "SMB         10.10.0.5      445    DC01             [*] Windows Server 2019 Build 17763 x64 (name:DC01) (domain:corp.local) (signing:False) (SMBv1:False)",
  "SMB         10.10.0.5      445    DC01             [+] corp.local\\Administrator:Passw0rd! (Pwn3d!)",
  "SMB         10.10.0.5      445    DC01             [*] Enumerated shares",
  "SMB         10.10.0.5      445    DC01             C$              READ,WRITE      Default share",
].join("\n")

beforeAll(async () => {
  fs.mkdirSync(binDirectory, { recursive: true })
  fs.writeFileSync(path.join(binDirectory, "nxc"), `#!/bin/sh\ncat <<'EOF'\n${NXC_OUTPUT}\nEOF\n`, { mode: 0o755 })
  fs.writeFileSync(
    path.join(directory, "fuckcode.jsonc"),
    `{
      "pentest": {
        "enabled": true,
        "evidenceDir": "${evidenceDirectory}",
        "scope": { "domains": ["corp.local"], "cidrs": ["10.10.0.0/24"] },
      },
    }`,
  )
  process.env.OPENCODE_CONFIG_DIR = directory
  process.env.PATH = binDirectory + ":" + previousPath

  const context = {
    tool: {
      transform: (callback: (editor: unknown) => void) =>
        Effect.sync(() =>
          callback({
            add: (value: unknown) => {
              tool = value
            },
          }),
        ),
    },
    session: { hook: () => Effect.void },
  }
  await Effect.runPromise(Effect.scoped(plugin.effect(context as never)))
})

afterAll(() => {
  process.env.PATH = previousPath
  process.env.OPENCODE_CONFIG_DIR = previousConfig
  fs.rmSync(directory, { recursive: true, force: true })
})

describe("nxc_run tool", () => {
  test("executes nxc and records findings", async () => {
    const result = (await Effect.runPromise(
      tool.execute(
        { protocol: "smb", target: "10.10.0.5", user: "Administrator", password: "Passw0rd!" },
        {} as never,
      ),
    )) as { output: any; content: string }
    expect(result.output).toMatchObject({ hosts: 1, findings: 4, failedLogons: 0, timedOut: false })
    expect(result.output.unsigned).toEqual(["10.10.0.5 (DC01)"])
    expect(result.output.credentials).toEqual([
      { host: "10.10.0.5", account: "corp.local\\Administrator", pwned: true },
    ])
    expect(result.content).toContain("Pwn3d")
    expect(result.content).not.toContain("Passw0rd")

    const db = new Database(path.join(evidenceDirectory, "evidence.db"))
    try {
      const audit = db.query("SELECT command FROM audit_log WHERE id = ?").get(result.output.evidenceId) as {
        command: string
      }
      expect(audit.command).toContain("-p ***")
      expect(audit.command).not.toContain("Passw0rd")
      const rows = db.query("SELECT COUNT(*) AS count FROM findings WHERE audit_log_id = ?").get(
        result.output.evidenceId,
      ) as { count: number }
      expect(rows.count).toBe(result.output.findings)
    } finally {
      db.close()
    }
  })

  test("refuses targets outside scope", async () => {
    const exit = await Effect.runPromiseExit(tool.execute({ protocol: "smb", target: "10.10.1.5" }, {} as never))
    expect(exit._tag).toBe("Failure")
    expect(JSON.stringify(exit)).toContain("outside pentest.scope.cidrs")
  })

  test("refuses positional args that could smuggle extra targets", async () => {
    const exit = await Effect.runPromiseExit(
      tool.execute({ protocol: "smb", target: "10.10.0.5", args: ["10.20.0.0/24"] }, {} as never),
    )
    expect(exit._tag).toBe("Failure")
    expect(JSON.stringify(exit)).toContain("args must be flags")
  })
})
