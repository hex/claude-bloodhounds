// ABOUTME: Draws one row above the prompt from the last scan's findings.json: open findings by severity, what is new,
// ABOUTME: new KEV entries and the scan's age. Its Brief button runs /claude-bloodhounds:brief; it reads, never scans.
import { atom, read, update } from 'claude-code'
import type { Register } from 'claude-code'

import type { Band, OpenCount } from '../types'

// The findings.json shape this version reads: store.SCHEMA in lib/bloodhounds/store.py.
export const SCHEMA = 2
// Severities in the order status.py and the report list them.
export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'] as const
// A scan older than this reads as stale: STALE_HOURS in lib/bloodhounds/status.py.
export const STALE_HOURS = 26
// Claude Code's red, the band's own colour, so it follows the light and dark themes.
export const BAND_RED = 'error'
// Claude Code's yellow, for a stale scan.
export const STALE_YELLOW = 'warning'
// Each minute: picks up a scan the daily schedule wrote and moves the age on.
const POLL_MS = 60_000
export const BRIEF_COMMAND = 'claude-bloodhounds:brief'
export const SCAN_COMMAND = 'claude-bloodhounds:scan'

const band = atom({ plugin: 'claude-bloodhounds', key: 'band' } as const, null as Band)

type Report = { open: OpenCount[]; newFindings: number; newKev: number; kevMatches: number; generatedAtMs: number }

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function count(counts: Record<string, unknown>, key: string): number {
  const value = counts[key]
  if (typeof value !== 'number' || !Number.isInteger(value) || value < 0) {
    throw new Error(`counts.${key} is ${JSON.stringify(value)}, not a count`)
  }
  return value
}

// Parses findings.json text into the counts the band shows; throws naming the field that is wrong.
export function parseFindings(text: string): Report {
  const doc: unknown = JSON.parse(text)
  if (!isRecord(doc)) throw new Error('it is not a JSON object')
  if (doc.schema !== SCHEMA) {
    throw new Error(`it is schema ${JSON.stringify(doc.schema)}, and this version reads only schema ${SCHEMA}. Delete it and scan again`)
  }
  const { counts, new_kev: newKev, generated_at: generatedAt } = doc
  if (!isRecord(counts)) throw new Error('counts is not an object')
  if (!Array.isArray(newKev)) throw new Error('new_kev is not a list')
  const generatedAtMs = typeof generatedAt === 'string' ? Date.parse(generatedAt) : NaN
  if (Number.isNaN(generatedAtMs)) throw new Error(`generated_at is ${JSON.stringify(generatedAt)}, not a time`)
  const open = SEVERITIES.map(severity => ({ severity, count: count(counts, severity) })).filter(item => item.count > 0)
  const kevMatches = newKev.filter(entry => isRecord(entry) && entry.possible_match === true).length
  return { open, newFindings: count(counts, 'new'), newKev: newKev.length, kevMatches, generatedAtMs }
}

function plural(n: number, one: string, many: string): string {
  return `${n} ${n === 1 ? one : many}`
}

export const register: Register = on => {
  on('ui.render', { component: 'AbovePrompt' }, async ($, e, next) => {
    if (e.props.hasSurvey) return next(e)
    const shown = await read($, band)
    if (shown === null) return next(e)
    const { Box, Button, Text } = $.ui.resolve(e)
    const label = (
      <Box flexShrink={0}>
        <Text color={BAND_RED} weight="bold">
          bloodhounds
        </Text>
      </Box>
    )
    if (shown.kind === 'no-scan') {
      return (
        <Box flexDirection="row" gap={1}>
          {label}
          <Text dimColor>no scan yet</Text>
          <Button key="scan" label="Scan" onPress={() => $.command.run({ command: SCAN_COMMAND })} />
        </Box>
      )
    }
    if (shown.kind === 'unreadable') {
      return (
        <Box flexDirection="row" gap={1}>
          {label}
          <Box flexShrink={1}>
            <Text dimColor wrap="truncate-end">
              {shown.reason}
            </Text>
          </Box>
        </Box>
      )
    }
    const critical = shown.open.find(item => item.severity === 'critical')
    const others = shown.open.filter(item => item.severity !== 'critical').map(item => `${item.count} ${item.severity}`)
    const open =
      shown.open.length === 0 ? 'nothing open' : others.length === 0 ? 'open' : `${critical === undefined ? '' : '· '}${others.join(' · ')} open`
    const isStale = shown.ageHours >= STALE_HOURS
    // One line: on a narrow terminal the counts are cut at their end, and the label and Brief keep their width.
    // A stale age leads, so its warning survives the cut.
    return (
      <Box flexDirection="row" gap={1}>
        {label}
        <Box flexShrink={1}>
          <Text wrap="truncate-end">
            {isStale ? <Text color={STALE_YELLOW}>{`scanned ${shown.ageHours} h ago · `}</Text> : null}
            {critical === undefined ? null : <Text weight="bold">{`${critical.count} critical `}</Text>}
            <Text dimColor>{open}</Text>
            {shown.newFindings > 0 ? <Text weight="bold">{` · ${shown.newFindings} new`}</Text> : null}
            {shown.newKev > 0 ? (
              <Text weight={shown.kevMatches > 0 ? 'bold' : undefined} dimColor={shown.kevMatches === 0}>
                {` · ${plural(shown.newKev, 'new KEV entry', 'new KEV entries')} (${plural(shown.kevMatches, 'possible match', 'possible matches')})`}
              </Text>
            ) : null}
            {isStale ? null : <Text dimColor>{` · scanned ${shown.ageHours} h ago`}</Text>}
          </Text>
        </Box>
        <Box flexShrink={0}>
          <Button key="brief" label="Brief" onPress={() => $.command.run({ command: BRIEF_COMMAND })} />
        </Box>
      </Box>
    )
  })

  on('session.start', async ($, e, next) => {
    let path: string | undefined
    try {
      const dir = (await $.env.get('BLOODHOUNDS_DATA_DIR')) || (await $.process.hookEnv()).CLAUDE_PLUGIN_DATA
      if (!dir) throw new Error('Claude Code gave no CLAUDE_PLUGIN_DATA')
      path = `${dir}/findings.json`
    } catch (error) {
      await update($, band, (): Band => ({ kind: 'unreadable', reason: `no data folder: ${(error as Error).message}` }))
      return next(e)
    }
    const findings = path
    let readMtimeMs: number | undefined
    let report: Report | undefined

    const show = async (shown: Band) => {
      if (JSON.stringify(await read($, band)) !== JSON.stringify(shown)) await update($, band, () => shown)
    }

    const poll = async () => {
      if (!(await $.fs.exists(findings))) {
        readMtimeMs = undefined
        await show({ kind: 'no-scan' })
        return
      }
      try {
        const { mtimeMs } = await $.fs.stat(findings)
        if (mtimeMs !== readMtimeMs) {
          readMtimeMs = mtimeMs
          report = undefined
          report = parseFindings(await $.fs.read(findings))
        }
      } catch (error) {
        await show({ kind: 'unreadable', reason: `cannot read findings.json: ${(error as Error).message}` })
        return
      }
      if (report === undefined) return
      const ageHours = Math.max(0, Math.floor(((await $.clock.now()) - report.generatedAtMs) / 3_600_000))
      const { generatedAtMs: _, ...counts } = report
      await show({ kind: 'report', ...counts, ageHours })
    }

    await poll()
    $.clock.every(POLL_MS, poll)
    return next(e)
  })
}
