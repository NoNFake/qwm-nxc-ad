import { Database } from "bun:sqlite"
import crypto from "node:crypto"
import fs from "node:fs"
import path from "node:path"
import type { Finding } from "./nxc"

export interface EvidenceInput {
  readonly evidenceDir: string
  readonly toolName: string
  readonly command: string
  readonly summary: string
  readonly rawOutput: string
  readonly findings: readonly Finding[]
}

/** Writes the raw log, audit_log row and findings rows into the shared evidence.db. */
export function writeEvidence(input: EvidenceInput): string {
  const id = crypto.randomBytes(32).toString("hex")
  fs.mkdirSync(input.evidenceDir, { recursive: true })
  const rawPath = path.join(input.evidenceDir, `${id}.log`)
  fs.writeFileSync(rawPath, input.rawOutput)

  const db = new Database(path.join(input.evidenceDir, "evidence.db"))
  try {
    db.run("PRAGMA journal_mode = WAL")
    db.run("PRAGMA busy_timeout = 5000")
    db.run(`
      CREATE TABLE IF NOT EXISTS audit_log (
        id TEXT PRIMARY KEY,
        tool_name TEXT NOT NULL,
        command TEXT NOT NULL,
        summary TEXT NOT NULL,
        raw_path TEXT NOT NULL,
        size INTEGER NOT NULL,
        created_at INTEGER NOT NULL,
        trace_id TEXT,
        scope TEXT
      )
    `)
    db.run(`
      CREATE TABLE IF NOT EXISTS findings (
        id TEXT PRIMARY KEY,
        audit_log_id TEXT NOT NULL,
        category TEXT NOT NULL,
        severity TEXT NOT NULL,
        description TEXT NOT NULL,
        evidence_ref TEXT,
        created_at INTEGER NOT NULL,
        host TEXT,
        port INTEGER,
        protocol TEXT,
        service TEXT,
        data TEXT,
        confidence TEXT,
        cwe TEXT,
        cvss_score REAL,
        cvss_vector TEXT,
        FOREIGN KEY (audit_log_id) REFERENCES audit_log(id)
      )
    `)

    db.run(
      "INSERT INTO audit_log (id, tool_name, command, summary, raw_path, size, created_at, trace_id, scope) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
      [id, input.toolName, input.command, input.summary, rawPath, Buffer.byteLength(input.rawOutput), Date.now(), null, null],
    )

    try {
      db.run(`
        CREATE VIRTUAL TABLE IF NOT EXISTS evidence_fts USING fts5(
          command, summary, raw_content,
          tokenize='trigram'
        )
      `)
      const row = db.query("SELECT rowid FROM audit_log WHERE id = ?").get(id) as { rowid: number } | null
      if (row) {
        const raw = input.rawOutput.length > 65536 ? input.rawOutput.slice(0, 65536) : input.rawOutput
        db.run("INSERT INTO evidence_fts (rowid, command, summary, raw_content) VALUES (?, ?, ?, ?)", [
          row.rowid,
          input.toolName + " " + input.command,
          input.summary,
          raw,
        ])
      }
    } catch {}

    const insert = db.prepare(
      "INSERT INTO findings (id, audit_log_id, category, severity, description, evidence_ref, created_at, host, port, protocol, service, data, confidence, cwe, cvss_score, cvss_vector) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    const seen = new Set<string>()
    for (const finding of input.findings) {
      const key = `${finding.category}|${finding.description}|${finding.host ?? ""}|${finding.port ?? ""}`
      if (seen.has(key)) continue
      seen.add(key)
      insert.run(
        crypto.randomBytes(32).toString("hex"),
        id,
        finding.category,
        finding.severity,
        finding.description,
        finding.evidenceRef ?? null,
        Date.now(),
        finding.host ?? null,
        finding.port ?? null,
        finding.protocol ?? null,
        finding.service ?? null,
        finding.data ? JSON.stringify(finding.data) : null,
        finding.confidence ?? null,
        null,
        null,
        null,
      )
    }
  } finally {
    db.close()
  }

  return id
}
