// ABOUTME: The bloodhounds mod's session state: the band's counts above the prompt and the pane's brief.
// ABOUTME: The poll of findings.json writes both; the AbovePrompt and Pane hooks read them.

// One severity with findings still open, such as { severity: 'high', count: 16 }.
export type OpenCount = { severity: string; count: number }

// null until the first poll; 'no-scan' with no findings.json; 'unreadable' when findings.json or the data folder
// can't be read, with the reason; 'report' with the counts of the last scan, its age in whole hours, the time it ran,
// whether Dismiss hid that scan, and whether a scan could help: false when bloodhounds refuses the data folder (it exits 2).
export type Band =
  | null
  | { kind: 'no-scan' }
  | { kind: 'unreadable'; reason: string }
  | {
      kind: 'report'
      open: readonly OpenCount[]
      newFindings: number
      newKev: number
      kevMatches: number
      failedChecks: number
      zeroWireMatches: number
      ageHours: number
      scannedAtMs: number
      dismissed: boolean
      offersScan: boolean
    }

// A name and the page it links to: an https url the CLI built from a checked id, or null when the id did not pass.
export type Ref = { label: string; url: string | null }

// A System Settings pane a fix sends the person to: its address, from the mod's own table and never from the brief, and
// whether an IT team that manages the Mac may rely on the service the fix turns off.
export type SettingsLink = { url: string; askIt: boolean }

// One finding to fix that is not a Homebrew advisory: sharing, a listener, the firewall, an OS update.
// suppressAs is what Suppress hands the suppress skill: the finding's fingerprint, or null, and no button, when the
// fingerprint holds a character outside letters, digits, spaces and ._:@+/()-. settings is null for a fix done elsewhere
// than System Settings.
export type Action = {
  fingerprint: string
  severity: string
  title: string
  fix: string
  isNew: boolean
  link: Ref | null
  suppressAs: string | null
  settings: SettingsLink | null
}

// The highest EPSS score of any one of a formula's CVEs, never a combined chance.
export type TopEpss = { score: number; cve: Ref | null }

// One formula's open advisories. upgradeTo and upgrade are set when Homebrew has a newer version; fix otherwise.
export type FormulaRow = {
  formula: Ref
  version: string
  open: readonly OpenCount[]
  kev: boolean
  topEpss: TopEpss | null
  upgradeTo: string | null
  upgrade: string | null
  fix: string | null
  // The Zero Wire briefings that share a CVE with one of its advisories, by title.
  briefings: readonly Ref[]
  // The name Suppress and Upgrade hand their skills, or null, and neither button, for a name outside a formula's form.
  name: string | null
}

// A KEV entry added since the last scan whose vendor or product shares a word with an app or formula here.
export type KevMatch = { cve: Ref; vendor: string; product: string; matchedOn: readonly string[] }

// A formula a briefing's tags name, checked against OSV's Bitnami ranges for one of the briefing's CVE ids: fixed, affected,
// or unverified for the reason reasonLabel words. recordAgeHours is the age at the scan of an old cached record that gave
// the verdict, when one stood in for a failed fetch.
export type Check = {
  formula: string
  installed: string | null
  cve: Ref
  verdict: 'fixed' | 'affected' | 'unverified'
  fixedIn: string | null
  reasonLabel: string | null
  recordAgeHours: number | null
}

// A Cloudflare Radar Zero Wire briefing that concerns this Mac: it shares foundCves with the formulae's findings, or one
// of its tags names what matchedOn lists. checks are its formulae checked against its CVE ids; possibleMatch is what its
// tags name that no check covers. The title links to its page.
export type Briefing = {
  briefing: Ref
  lastReviewed: string
  foundCves: readonly Ref[]
  formulae: readonly string[]
  matchedOn: readonly string[]
  checks: readonly Check[]
  possibleMatch: readonly string[]
}

// A coverage finding of the brief: its title and its fix.
export type Coverage = { title: string; fix: string }

// What bloodhounds brief --json says, less the age, which the poll moves on each minute.
export type Brief = {
  open: readonly OpenCount[]
  newFindings: number
  resolved: number
  kev: string
  epss: string
  zeroWire: { status: string; briefings: readonly Briefing[] }
  actions: readonly Action[]
  homebrew: readonly FormulaRow[]
  shared: readonly { formulae: readonly string[]; cves: readonly Ref[] }[]
  outdated: string | null
  newKev: { count: number; matches: readonly KevMatch[] }
  // What the scan could not check; partial, the checks that ran and skipped some items.
  unknown: readonly Coverage[]
  partial: readonly Coverage[]
  report: string
  sources: readonly Ref[]
}

// The pane's view: the band's states, its unreadable one also saying whether to offer Scan, or the brief with the
// scan's age in whole hours. offersScan is false when a scan cannot help: there is no data folder, or bloodhounds refuses the one there is (it exits 2).
export type PaneView =
  | null
  | { kind: 'no-scan' }
  | { kind: 'unreadable'; reason: string; offersScan: boolean }
  | { kind: 'brief'; brief: Brief; ageHours: number }

declare module 'claude-code' {
  interface PluginState {
    'claude-bloodhounds': { band: Shaped<Band>; pane: Shaped<PaneView> }
  }
}
