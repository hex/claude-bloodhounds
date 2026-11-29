// ABOUTME: The colours the band and the pane share: Claude Code theme keys, so both follow its light and dark themes.

// Claude Code's red, the mod's own colour.
export const RED = 'error'
// Claude Code's yellow, for a stale scan and medium findings.
export const YELLOW = 'warning'

// Claude Code's text colour for words on a filled background, readable in its light and dark themes.
export const ON_FILL = 'inverseText'
// Claude Code's blue, for the buttons: a press is an action, and the blue sets it apart from the report's words.
export const ACTION = 'suggestion'
// Claude Code's quiet grey, for the rules between table rows and the column headings.
export const RULE = 'subtle'

export type Style = { color?: string; weight?: 'bold'; dimColor?: boolean }
export type Badge = { backgroundColor: string; color: string; weight: 'bold' }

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

// A severity as a label on a filled background: critical and high on red, medium on yellow, low and info on grey.
export function severityBadge(severity: string): Badge {
  switch (severity) {
    case 'critical':
    case 'high':
      return { backgroundColor: RED, color: ON_FILL, weight: 'bold' }
    case 'medium':
      return { backgroundColor: YELLOW, color: ON_FILL, weight: 'bold' }
    case 'low':
    case 'info':
      return { backgroundColor: 'inactive', color: ON_FILL, weight: 'bold' }
    default:
      throw new Error(`no badge for severity ${JSON.stringify(severity)}`)
  }
}
