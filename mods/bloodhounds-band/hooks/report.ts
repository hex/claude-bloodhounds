// ABOUTME: Reads what the bloodhounds CLI writes: findings.json for the band's counts and brief --json for the pane.
// ABOUTME: Each parser checks the shape it was given and throws naming the field that is wrong.
import type { Action, Brief, Briefing, Check, Coverage, FormulaRow, KevMatch, OpenCount, Ref, SettingsLink } from '../types'

// The findings.json shape this version reads: store.SCHEMA in lib/bloodhounds/store.py.
export const SCHEMA = 3
// The brief --json shape this version reads: Version in internal/brief/brief.go.
export const BRIEF_VERSION = 2
// Severities in the order status.py and the report list them.
export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'] as const
// A scan older than this reads as stale: STALE_HOURS in lib/bloodhounds/status.py.
export const STALE_HOURS = 26
// Control characters in feed text (a KEV vendor name) would make the terminal refuse the drawing.
const CONTROL = /[\u0000-\u001f\u007f-\u009f]/g
// What Suppress may hand the suppress skill, which Claude reads and quotes into a shell command: the session-start
// note's characters (safe_id in lib/bloodhounds/status.py), and a formula name as collect.py's FORMULA_NAME checks it.
const SUPPRESSIBLE = /^[A-Za-z0-9 ._:@+/()-]{1,120}$/
const FORMULA_NAME = /^[A-Za-z0-9][A-Za-z0-9@._+/-]{0,127}$/
// The fingerprint of a check the scan could not run: newFinding("coverage:collector:" + collector) in
// internal/analyze/findings.go. A check that ran and skipped some items is coverage:partial:, which does not count.
const FAILED_CHECK = 'coverage:collector:'
// The fingerprint of a Zero Wire check that found an installed formula affected: zeroWireFingerprint in
// internal/analyze/osv.go, "zero-wire:" + the CVE id + ":" + the formula.
const ZERO_WIRE_MATCH = 'zero-wire:'
const SETTINGS = 'x-apple.systempreferences:'
// The System Settings pane each fix names, by the finding's fingerprint, as tried on macOS 27.2. The Sharing anchors open
// the service's own sheet; Network's Firewall anchor opens Network, one click from the Firewall page; File Sharing has no
// anchor that opens its sheet.
const SETTINGS_PANES = new Map<string, SettingsLink>([
  ['sharing:remote_login', { url: `${SETTINGS}com.apple.Sharing-Settings.extension?Services_RemoteLogin`, askIt: true }],
  ['sharing:screen_sharing', { url: `${SETTINGS}com.apple.Sharing-Settings.extension?Services_ScreenSharing`, askIt: true }],
  ['sharing:remote_management', { url: `${SETTINGS}com.apple.Sharing-Settings.extension?Services_ARDService`, askIt: true }],
  ['sharing:file_sharing', { url: `${SETTINGS}com.apple.Sharing-Settings.extension`, askIt: false }],
  ['posture:firewall:off', { url: `${SETTINGS}com.apple.Network-Settings.extension?Firewall`, askIt: false }],
  ['posture:filevault:off', { url: `${SETTINGS}com.apple.settings.PrivacySecurity.extension?FileVault`, askIt: false }],
])
const SOFTWARE_UPDATE: SettingsLink = { url: `${SETTINGS}com.apple.Software-Update-Settings.extension`, askIt: false }

export function settingsLink(fingerprint: string): SettingsLink | null {
  if (fingerprint.startsWith('os-update:')) return SOFTWARE_UPDATE
  return SETTINGS_PANES.get(fingerprint) ?? null
}

export type Report = {
  open: OpenCount[]
  newFindings: number
  newKev: number
  kevMatches: number
  failedChecks: number
  zeroWireMatches: number
  generatedAtMs: number
}

type Json = Record<string, unknown>

function isRecord(value: unknown): value is Json {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function record(value: unknown, path: string): Json {
  if (!isRecord(value)) throw new Error(`${path} is ${JSON.stringify(value)}, not an object`)
  return value
}

function text(value: unknown, path: string): string {
  if (typeof value !== 'string') throw new Error(`${path} is ${JSON.stringify(value)}, not text`)
  return value.replace(CONTROL, ' ')
}

function flag(value: unknown, path: string): boolean {
  if (typeof value !== 'boolean') throw new Error(`${path} is ${JSON.stringify(value)}, not true or false`)
  return value
}

function score(value: unknown, path: string): number {
  if (typeof value !== 'number' || !(value >= 0 && value <= 1)) throw new Error(`${path} is ${JSON.stringify(value)}, not a score from 0 to 1`)
  return value
}

function hours(value: unknown, path: string): number {
  if (typeof value !== 'number' || !(value >= 0)) throw new Error(`${path} is ${JSON.stringify(value)}, not an age in hours`)
  return value
}

function list<T>(value: unknown, path: string, item: (value: unknown, path: string) => T): T[] {
  if (!Array.isArray(value)) throw new Error(`${path} is ${JSON.stringify(value)}, not a list`)
  return value.map((one, index) => item(one, `${path}[${index}]`))
}

function nullable<T>(value: unknown, path: string, item: (value: unknown, path: string) => T): T | null {
  return value === null ? null : item(value, path)
}

function count(counts: Json, key: string, path = 'counts'): number {
  const value = counts[key]
  if (typeof value !== 'number' || !Number.isInteger(value) || value < 0) {
    throw new Error(`${path}.${key} is ${JSON.stringify(value)}, not a count`)
  }
  return value
}

function severity(value: unknown, path: string): string {
  const name = text(value, path)
  if (!(SEVERITIES as readonly string[]).includes(name)) throw new Error(`${path} is ${JSON.stringify(value)}, not a severity`)
  return name
}

function openCounts(counts: Json, path: string): OpenCount[] {
  return SEVERITIES.map(name => ({ severity: name, count: counts[name] === undefined ? 0 : count(counts, name, path) })).filter(
    item => item.count > 0,
  )
}

// A link the CLI built: https only, so a drawn Link never opens another scheme.
function url(value: unknown, path: string): string | null {
  if (value === null) return null
  const href = text(value, path)
  if (!href.startsWith('https://')) throw new Error(`${path} is ${JSON.stringify(value)}, not an https link`)
  return href
}

function ref(label: unknown, href: unknown, path: string): Ref {
  return { label: text(label, `${path}.label`), url: url(href, `${path}.url`) }
}

// A CVE id and its NVD page, as { cve, url }.
function cveRef(value: unknown, path: string): Ref {
  const item = record(value, path)
  return ref(item.cve, item.url, path)
}

function source(value: unknown, path: string): Ref {
  const item = record(value, path)
  return ref(item.label, item.url, path)
}

// Parses findings.json text into the counts the band shows.
export function parseFindings(raw: string): Report {
  const doc: unknown = JSON.parse(raw)
  if (!isRecord(doc)) throw new Error('it is not a JSON object')
  if (doc.schema !== SCHEMA) {
    throw new Error(`it is schema ${JSON.stringify(doc.schema)}, and this version reads only schema ${SCHEMA}. Delete it and scan again`)
  }
  const { counts, new_kev: newKev, generated_at: generatedAt } = doc
  if (!isRecord(counts)) throw new Error('counts is not an object')
  if (!Array.isArray(newKev)) throw new Error('new_kev is not a list')
  const generatedAtMs = typeof generatedAt === 'string' ? Date.parse(generatedAt) : NaN
  if (Number.isNaN(generatedAtMs)) throw new Error(`generated_at is ${JSON.stringify(generatedAt)}, not a time`)
  const open = SEVERITIES.map(name => ({ severity: name, count: count(counts, name) })).filter(item => item.count > 0)
  const kevMatches = newKev.filter(entry => isRecord(entry) && entry.possible_match === true).length
  const unsuppressed = list(doc.findings, 'findings', (value, path) => {
    const item = record(value, path)
    return { fingerprint: text(item.fingerprint, `${path}.fingerprint`), status: text(item.status, `${path}.status`) }
  }).filter(item => item.status !== 'suppressed')
  const failedChecks = unsuppressed.filter(item => item.fingerprint.startsWith(FAILED_CHECK)).length
  const zeroWireMatches = unsuppressed.filter(item => item.fingerprint.startsWith(ZERO_WIRE_MATCH)).length
  return { open, newFindings: count(counts, 'new'), newKev: newKev.length, kevMatches, failedChecks, zeroWireMatches, generatedAtMs }
}

function action(value: unknown, path: string): Action {
  const item = record(value, path)
  const fingerprint = text(item.fingerprint, `${path}.fingerprint`)
  return {
    fingerprint,
    severity: severity(item.severity, `${path}.severity`),
    title: text(item.title, `${path}.title`),
    fix: text(item.fix, `${path}.fix`),
    isNew: flag(item.is_new, `${path}.is_new`),
    link: nullable(item.link, `${path}.link`, source),
    suppressAs: suppressible(item.fingerprint, `${path}.fingerprint`),
    settings: settingsLink(fingerprint),
  }
}

function suppressible(value: unknown, path: string): string | null {
  if (typeof value !== 'string') throw new Error(`${path} is ${JSON.stringify(value)}, not text`)
  return SUPPRESSIBLE.test(value) ? value : null
}

function formulaRow(value: unknown, path: string): FormulaRow {
  const item = record(value, path)
  return {
    formula: ref(item.formula, item.url, path),
    version: text(item.version, `${path}.version`),
    open: openCounts(record(item.severities, `${path}.severities`), `${path}.severities`),
    kev: flag(item.kev, `${path}.kev`),
    topEpss: nullable(item.top_epss, `${path}.top_epss`, (top, at) => {
      const epss = record(top, at)
      return { score: score(epss.score, `${at}.score`), cve: epss.cve === null ? null : ref(epss.cve, epss.url, at) }
    }),
    upgradeTo: nullable(item.upgrade_to, `${path}.upgrade_to`, text),
    upgrade: nullable(item.upgrade, `${path}.upgrade`, text),
    fix: nullable(item.fix, `${path}.fix`, text),
    briefings: list(item.briefings, `${path}.briefings`, source),
    name: typeof item.formula === 'string' && FORMULA_NAME.test(item.formula) ? item.formula : null,
  }
}

function kevMatch(value: unknown, path: string): KevMatch {
  const item = record(value, path)
  return {
    cve: ref(item.cve, item.url, path),
    vendor: text(item.vendor, `${path}.vendor`),
    product: text(item.product, `${path}.product`),
    matchedOn: list(item.matched_on, `${path}.matched_on`, text),
  }
}

const VERDICTS = ['fixed', 'affected', 'unverified'] as const

function check(value: unknown, path: string): Check {
  const item = record(value, path)
  const verdict = VERDICTS.find(name => name === item.verdict)
  if (verdict === undefined) throw new Error(`${path}.verdict is ${JSON.stringify(item.verdict)}, not a verdict`)
  const reasonLabel = nullable(item.reason_label, `${path}.reason_label`, text)
  if ((verdict === 'unverified') !== (reasonLabel !== null)) {
    throw new Error(`${path}.reason_label is ${JSON.stringify(item.reason_label)} for the verdict ${verdict}`)
  }
  return {
    formula: text(item.formula, `${path}.formula`),
    installed: nullable(item.installed, `${path}.installed`, text),
    cve: cveRef(item.cve, `${path}.cve`),
    verdict,
    fixedIn: nullable(item.fixed_in, `${path}.fixed_in`, text),
    reasonLabel,
    recordAgeHours: nullable(item.record_age_hours, `${path}.record_age_hours`, hours),
  }
}

function briefing(value: unknown, path: string): Briefing {
  const item = record(value, path)
  return {
    briefing: ref(item.title, item.url, path),
    lastReviewed: text(item.last_reviewed, `${path}.last_reviewed`),
    foundCves: list(item.found_cves, `${path}.found_cves`, cveRef),
    formulae: list(item.formulae, `${path}.formulae`, text),
    matchedOn: list(item.matched_on, `${path}.matched_on`, text),
    checks: list(item.checks, `${path}.checks`, check),
    possibleMatch: list(item.possible_match, `${path}.possible_match`, text),
  }
}

function coverage(value: unknown, path: string): Coverage {
  const item = record(value, path)
  return { title: text(item.title, `${path}.title`), fix: text(item.fix, `${path}.fix`) }
}

// Parses what bloodhounds brief --json printed into the pane's brief.
export function parseBrief(raw: string): Brief {
  const doc = record(JSON.parse(raw), 'the brief')
  if (doc.version !== BRIEF_VERSION) {
    throw new Error(`it is version ${JSON.stringify(doc.version)}, and this pane reads only version ${BRIEF_VERSION}`)
  }
  const counts = record(doc.counts, 'counts')
  const newKev = record(doc.new_kev, 'new_kev')
  const zeroWire = record(doc.zero_wire, 'zero_wire')
  return {
    open: openCounts(counts, 'counts'),
    newFindings: count(counts, 'new'),
    resolved: count(counts, 'resolved'),
    kev: text(doc.kev, 'kev'),
    epss: text(doc.epss, 'epss'),
    zeroWire: { status: text(zeroWire.status, 'zero_wire.status'), briefings: list(zeroWire.briefings, 'zero_wire.briefings', briefing) },
    actions: list(doc.actions, 'actions', action),
    homebrew: list(doc.homebrew, 'homebrew', formulaRow),
    shared: list(doc.shared, 'shared', (value, path) => {
      const item = record(value, path)
      return {
        formulae: list(item.formulae, `${path}.formulae`, text),
        cves: list(item.cves, `${path}.cves`, cveRef),
      }
    }),
    outdated: nullable(doc.outdated, 'outdated', text),
    newKev: { count: count(newKev, 'count', 'new_kev'), matches: list(newKev.matches, 'new_kev.matches', kevMatch) },
    unknown: list(doc.unknown, 'unknown', coverage),
    partial: list(doc.partial, 'partial', coverage),
    report: text(doc.report, 'report'),
    sources: list(doc.sources, 'sources', source),
  }
}
