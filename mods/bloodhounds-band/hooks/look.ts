// ABOUTME: The colours the band and the pane share: Claude Code theme keys, so both follow its light and dark themes.

// Claude Code's red, the mod's own colour.
export const RED = 'error'
// Claude Code's yellow, for a stale scan and medium findings.
export const YELLOW = 'warning'

export type Style = { color?: string; weight?: 'bold'; dimColor?: boolean }

// How a severity is drawn: critical bold red, high red, medium yellow, low and info dim.
export function severityStyle(severity: string): Style {
  switch (severity) {
    case 'critical':
      return { color: RED, weight: 'bold' }
    case 'high':
      return { color: RED }
    case 'medium':
      return { color: YELLOW }
    case 'low':
    case 'info':
      return { dimColor: true }
    default:
      throw new Error(`no style for severity ${JSON.stringify(severity)}`)
  }
}
