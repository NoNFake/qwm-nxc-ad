import { Plugin, Tool } from "@opencode/plugin/effect"
import { Effect, Schema } from "effect"
import crypto from "node:crypto"
import fs from "node:fs"
import os from "node:os"
import path from "node:path"
import { writeEvidence } from "./evidence"
import { displayCommand, findBinary, invalidArg, parseNxc, runNxc, summarize, toFindings, NXC_TIMEOUT_MS } from "./nxc"
import { checkTarget, loadSettings } from "./scope"

const Input = Schema.Struct({
  protocol: Schema.Literals(["smb", "ldap", "winrm", "kerberos"]),
  target: Schema.String,
  user: Schema.optionalKey(Schema.String),
  password: Schema.optionalKey(Schema.String),
  hash: Schema.optionalKey(Schema.String),
  args: Schema.optionalKey(Schema.Array(Schema.String)),
})

const Share = Schema.Struct({
  host: Schema.String,
  share: Schema.String,
  permissions: Schema.String,
})

const Credential = Schema.Struct({
  host: Schema.String,
  account: Schema.String,
  pwned: Schema.Boolean,
})

const Output = Schema.Struct({
  protocol: Schema.String,
  target: Schema.String,
  hosts: Schema.Number,
  unsigned: Schema.Array(Schema.String),
  shares: Schema.Array(Share),
  users: Schema.Array(Schema.String),
  credentials: Schema.Array(Credential),
  failedLogons: Schema.Number,
  findings: Schema.Number,
  evidenceId: Schema.String,
  timedOut: Schema.Boolean,
})

const CONTEXT_PROMPT =
  "For Active Directory / internal network enumeration (SMB, LDAP, WinRM, Kerberos), prefer nxc_run over raw cme/smbclient calls. " +
  "It runs NetExec, parses hosts, SMB signing, shares, users and valid credentials, and records everything to evidence.db for /findings and report_gen. " +
  "The target must already be inside pentest.scope."

export default Plugin.define({
  id: "nxc-ad",
  effect: Effect.fn(function* (ctx) {
    const projectDir = ctx.location?.project?.directory
    yield* ctx.tool.transform((editor) => {
      editor.add({
        name: "nxc_run",
        options: { codemode: false },
        description:
          "Run NetExec (nxc) against an in-scope AD host or CIDR. Parses hosts, SMB signing, shares, users and valid credentials (Pwn3d!) into evidence.db. " +
          "Use it for SMB/LDAP/WinRM/Kerberos enumeration instead of raw cme, smbclient or netexec shell calls.",
        input: Input,
        output: Output,
        execute: (input) =>
          Effect.tryPromise({
            try: async () => {
              const settings = loadSettings({ projectDir })
              if (!settings.enabled) {
                throw new Error(
                  `pentest mode is disabled; set pentest.enabled=true in ${settings.configPath ?? "the FuckCode config"}`,
                )
              }
              const verdict = checkTarget(settings.scope, input.target)
              if (!verdict.allowed) throw new Error(`refusing ${input.target}: ${verdict.reason}`)

              const extra = invalidArg(input.args)
              if (extra !== undefined) {
                throw new Error(
                  `args must be flags, got ${JSON.stringify(extra)}; use --flag=value so no extra target can be injected`,
                )
              }

              const binary = findBinary(["nxc", "netexec"])
              if (!binary) throw new Error("NetExec (nxc) not found in PATH; install it with: pipx install netexec")

              const logPath = path.join(os.tmpdir(), `fuckcode-nxc-${crypto.randomUUID()}.log`)
              try {
                const run = await runNxc(binary, input, logPath)
                if (!run.raw.trim()) {
                  const detail = run.stderr.trim() || `exit code ${run.exitCode}`
                  throw new Error(`nxc produced no output: ${detail.slice(-800)}`)
                }

                const parsed = parseNxc(run.raw)
                const findings = toFindings(parsed)
                const summary = summarize(input, parsed, findings.length)
                const evidenceId = writeEvidence({
                  evidenceDir: settings.evidenceDir,
                  toolName: "nxc",
                  command: displayCommand(input, path.basename(binary), logPath),
                  summary,
                  rawOutput: run.raw,
                  findings,
                })

                const notes = [
                  run.timedOut ? `nxc hit the ${NXC_TIMEOUT_MS / 1000}s timeout; results are partial` : undefined,
                  run.exitCode !== 0 ? `nxc exited with code ${run.exitCode}` : undefined,
                ].filter((note): note is string => note !== undefined)

                return {
                  output: {
                    protocol: input.protocol,
                    target: input.target,
                    hosts: parsed.hosts.length,
                    unsigned: parsed.hosts
                      .filter((host) => host.protocol === "smb" && host.signing === false)
                      .map((host) => `${host.host} (${host.hostname})`),
                    shares: parsed.shares.map((share) => ({
                      host: share.host,
                      share: share.share,
                      permissions: share.permissions,
                    })),
                    users: parsed.users.map((user) => user.user),
                    credentials: parsed.credentials.map((credential) => ({
                      host: credential.host,
                      account: credential.account,
                      pwned: credential.pwned,
                    })),
                    failedLogons: parsed.failedLogons,
                    findings: findings.length,
                    evidenceId,
                    timedOut: run.timedOut,
                  },
                  content: [
                    summary,
                    ...notes,
                    `evidence: ${evidenceId} (${path.join(settings.evidenceDir, "evidence.db")})`,
                  ].join("\n"),
                }
              } finally {
                fs.rmSync(logPath, { force: true })
              }
            },
            catch: (error) => new Tool.Error({ message: error instanceof Error ? error.message : String(error) }),
          }),
      })
    })

    yield* ctx.session.hook("context", (event) =>
      Effect.sync(() => {
        event.system.push({ type: "text", text: CONTEXT_PROMPT })
      }),
    )
  }),
})
