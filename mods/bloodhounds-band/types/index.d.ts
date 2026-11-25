// ABOUTME: The bloodhounds band's session state: what the row above the prompt shows about the last scan.
// ABOUTME: The poll of findings.json writes it; the AbovePrompt hook reads it.

// One severity with findings still open, such as { severity: 'high', count: 16 }.
export type OpenCount = { severity: string; count: number }

// null until the first poll; 'no-scan' with no findings.json; 'unreadable' when findings.json or the data folder
// can't be read, with the reason; 'report' with the counts of the last scan and its age in whole hours.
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
      ageHours: number
    }

declare module 'claude-code' {
  interface PluginState {
    'claude-bloodhounds': { band: Band }
  }
}
