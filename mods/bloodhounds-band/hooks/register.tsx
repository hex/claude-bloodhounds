// ABOUTME: Draws one row above the prompt from the last scan's findings.json, or says bin/bloodhounds is missing or does
// ABOUTME: not start, and the bloodhounds pane with its brief.
// ABOUTME: Brief runs /claude-bloodhounds:brief, Details or /bloodhounds opens the pane, Dismiss hides one scan's band,
// ABOUTME: Scan runs /claude-bloodhounds:scan with no report or a stale one, and
// ABOUTME: Suppress hands a finding to the suppress skill; the mod reads findings.json, never scans or writes it.
import { atom, read, update } from 'claude-code'
import type { EngineInterface, Register } from 'claude-code'

import type { Band, Brief, PaneView } from '../types'
import { RED, RULE, YELLOW, severityStyle } from './look'
import { actionButton, drawPane } from './pane'
import { STALE_HOURS, parseBrief, parseFindings, settingsLink } from './report'
import type { Report } from './report'

// Each minute: picks up a scan the daily schedule wrote and moves the age on.
const POLL_MS = 60_000
// How long bloodhounds brief --json may take; it reads findings.json and never scans.
const BRIEF_TIMEOUT_MS = 30_000
// How long bin/bloodhounds data-dir may take at load; it prints the data folder and never scans.
const DATA_DIR_TIMEOUT_MS = 10_000
// How long open may take to hand a System Settings address to macOS.
const OPEN_TIMEOUT_MS = 10_000
export const BRIEF_COMMAND = 'claude-bloodhounds:brief'
export const SCAN_COMMAND = 'claude-bloodhounds:scan'
export const SUPPRESS_COMMAND = 'claude-bloodhounds:suppress'
export const UPGRADE_COMMAND = 'claude-bloodhounds:upgrade'
// The hooks spell the command out: claude plugin validate counts a command.run hook as answering its own command only
// when the registration and the matcher name it literally.
export const PANE_COMMAND = 'bloodhounds'
export const PANE_ID = 'bloodhounds'
// The band's mark: a plain Unicode symbol, which every terminal font draws.
const SYMBOL = '◉'

// Change a tag when its value's type changes: the atom then declines what an earlier version stored.
const band = atom({ plugin: 'claude-bloodhounds', key: 'band' } as const, null as Band, { shape: 'band-5' })
const pane = atom({ plugin: 'claude-bloodhounds', key: 'pane' } as const, null as PaneView, { shape: 'pane-5' })
// The store key of the scan Dismiss hid, by the time it ran: kept across sessions, so every session hides that scan.
const DISMISSED_KEY = 'dismissedScanMs'

type ShownReport = Extract<NonNullable<Band>, { kind: 'report' }>

// Quiet unless something needs a look: a stale scan, new findings, a new KEV entry that may match this Mac, an open
// critical finding, a check the scan could not run or an open Zero Wire match, which keeps it up on every scan until the
// match resolves. /bloodhounds still shows the rest.
function needsLook(shown: ShownReport): boolean {
  return (
    shown.ageHours >= STALE_HOURS ||
    shown.newFindings > 0 ||
    shown.kevMatches > 0 ||
    shown.open.some(item => item.severity === 'critical') ||
    shown.failedChecks > 0 ||
    shown.zeroWireMatches > 0
  )
}

// Dismiss hides one scan's report until the next scan; a stale report shows anyway, as no scan came to replace it.
function isDismissedOut(shown: ShownReport): boolean {
  return shown.dismissed && shown.ageHours < STALE_HOURS && needsLook(shown)
}

function plural(n: number, one: string, many: string): string {
  return `${n} ${n === 1 ? one : many}`
}

// The guard and the session note are hooks that run bin/bloodhounds, and a hook that cannot run lets the session go
// on without a word, so the band says it: a missing file, or one that does not start. data-dir needs no scan, and
// bloodhounds always writes something when it runs it: the folder on stdout with exit 0, or with exit 1 or 2 one
// stderr line that starts with "bloodhounds" or "usage: bloodhounds" (a data folder it cannot use or refuses, which
// the brief run then reports). Any other ending means it did not run: the run rejects, or the process ends with another
// code, in silence or with someone else's words, as when dyld aborts it or macOS kills a binary it will not run (a run
// reads a signal as exit 1). A run still going at the timeout proves neither, so the band goes on.
async function binaryProblem($: EngineInterface, root: string, dir: string): Promise<string | null> {
  const off = 'the guard and the session note are off'
  const binary = `${root}/bin/bloodhounds`
  let isThere: boolean
  try {
    isThere = await $.fs.exists(binary)
  } catch (error) {
    return `${off} if bin/bloodhounds is missing; it could not be checked (${(error as Error).message})`
  }
  if (!isThere) return `${off}: bin/bloodhounds is missing`
  const startedMs = await $.clock.now()
  let ran: Awaited<ReturnType<EngineInterface['process']['run']>>
  try {
    ran = await $.process.run([binary, 'data-dir'], { env: { BLOODHOUNDS_DATA_DIR: dir }, timeoutMs: DATA_DIR_TIMEOUT_MS })
  } catch (error) {
    // The engine rejects a binary it cannot start at once and a run it stops at the timeout, so a rejection after half
    // the wait is the timeout, unless the clock moved by more than half the wait during the run.
    if ((await $.clock.now()) - startedMs >= DATA_DIR_TIMEOUT_MS / 2) return null
    return `${off}: bin/bloodhounds does not start (${(error as Error).message})`
  }
  const isAnswer =
    (ran.exitCode === 0 && ran.stdout.trim() !== '') || ((ran.exitCode === 1 || ran.exitCode === 2) && /^(usage: )?bloodhounds\b/.test(ran.stderr))
  if (isAnswer) return null
  const said = ran.stderr.trim()
  return `${off}: bin/bloodhounds does not start (it exited ${ran.exitCode} ${said ? `and said: ${said}` : 'with no output'})`
}

// Opens the pane, or says why the surface did not draw it.
async function openPane($: EngineInterface): Promise<string> {
  const opened = await $.ui.open({ id: PANE_ID, title: 'bloodhounds' })
  return opened.isPlaced ? 'bloodhounds pane opened.' : `bloodhounds pane: ${opened.reason}`
}

export const register: Register = on => {
  on('ui.render', { component: 'AbovePrompt' }, async ($, e, next) => {
    if (e.props.hasSurvey) return next(e)
    const shown = await read($, band)
    if (shown === null) return next(e)
    const ui = $.ui.resolve(e)
    const { Box, Text } = ui
    const label = (
      <Box flexShrink={0} flexDirection="row" gap={1}>
        <Text color={RED} weight="bold">
          {SYMBOL} bloodhounds
        </Text>
        <Text color={RULE}>│</Text>
      </Box>
    )
    if (shown.kind === 'no-scan') {
      return (
        <Box flexDirection="row" gap={1} paddingTop={1}>
          {label}
          <Text dimColor>no scan yet</Text>
          {actionButton(ui, e.surface, 'scan', 'Scan', () => $.command.run({ command: SCAN_COMMAND }))}
        </Box>
      )
    }
    if (shown.kind === 'unreadable') {
      return (
        <Box flexDirection="row" gap={1} paddingTop={1}>
          {label}
          <Box flexShrink={1}>
            <Text dimColor wrap="truncate-end">
              {shown.reason}
            </Text>
          </Box>
        </Box>
      )
    }
    const isStale = shown.ageHours >= STALE_HOURS
    if (!needsLook(shown) || isDismissedOut(shown)) return next(e)
    // One line: on a narrow terminal the counts are cut at their end, and the label and buttons keep their width.
    // A stale age, failed checks and Zero Wire matches lead, so the reasons the row is up survive the cut. The matches
    // are red, as their high severity is drawn.
    return (
      <Box flexDirection="row" gap={1} paddingTop={1}>
        {label}
        <Box flexShrink={1}>
          <Text wrap="truncate-end">
            {isStale ? <Text color={YELLOW}>{`scanned ${shown.ageHours} h ago · `}</Text> : null}
            {shown.failedChecks > 0 ? (
              <Text color={YELLOW}>{`${plural(shown.failedChecks, 'check', 'checks')} failed · `}</Text>
            ) : null}
            {shown.zeroWireMatches > 0 ? (
              <Text color={RED}>{`${plural(shown.zeroWireMatches, 'Zero Wire match', 'Zero Wire matches')} affected · `}</Text>
            ) : null}
            {shown.open.length === 0 ? <Text dimColor>nothing open</Text> : null}
            {shown.open.map((item, index) => (
              <Text>
                {index === 0 ? null : <Text dimColor>{' · '}</Text>}
                <Text weight="bold">{`${item.count}`}</Text>
                <Text {...severityStyle(item.severity)}>{` ${item.severity}`}</Text>
              </Text>
            ))}
            {shown.open.length === 0 ? null : <Text dimColor>{' open'}</Text>}
            {shown.newFindings > 0 ? <Text weight="bold">{` · ${shown.newFindings} new`}</Text> : null}
            {shown.newKev > 0 ? (
              <Text weight={shown.kevMatches > 0 ? 'bold' : undefined} dimColor={shown.kevMatches === 0} italic>
                {` · ${plural(shown.newKev, 'new KEV entry', 'new KEV entries')} (${plural(shown.kevMatches, 'possible match', 'possible matches')})`}
              </Text>
            ) : null}
            {isStale ? null : <Text dimColor>{` · scanned ${shown.ageHours} h ago`}</Text>}
          </Text>
        </Box>
        <Box flexShrink={0} flexDirection="row" gap={1}>
          {actionButton(ui, e.surface, 'brief', 'Brief', () => $.command.run({ command: BRIEF_COMMAND }))}
          {actionButton(ui, e.surface, 'details', 'Details', async () => {
            const said = await openPane($)
            if (said !== 'bloodhounds pane opened.') $.ui.toast(said)
          })}
          {/* Dismiss, or Scan once the report is stale, stands last, a column further off, so a press meant for Details
              neither hides the band nor starts a scan. */}
          {isStale ? (
            shown.offersScan ? (
              <Box marginLeft={1}>
                {actionButton(ui, e.surface, 'scan', 'Scan', () => $.command.run({ command: SCAN_COMMAND }))}
              </Box>
            ) : null
          ) : (
            <Box marginLeft={1}>
              {actionButton(ui, e.surface, 'dismiss', 'Dismiss', async () => {
                await $.store.set(DISMISSED_KEY, shown.scannedAtMs)
                await update($, band, (now: Band): Band =>
                  now?.kind === 'report' && now.scannedAtMs === shown.scannedAtMs ? { ...now, dismissed: true } : now,
                )
              })}
            </Box>
          )}
        </Box>
      </Box>
    )
  })

  on('ui.render', { component: 'Pane', requestId: PANE_ID }, async ($, e) => {
    const shownBand = await read($, band)
    return drawPane($.ui.resolve(e), e.surface, await read($, pane), {
      brief: () => $.command.run({ command: BRIEF_COMMAND }),
      scan: () => $.command.run({ command: SCAN_COMMAND }),
      suppress: (what: string) => $.command.run({ command: SUPPRESS_COMMAND, args: what }),
      upgrade: (formula: string) => $.command.run({ command: UPGRADE_COMMAND, args: formula }),
      // Clears the dismissal for every session: each reads the store on its next poll.
      showBand:
        shownBand?.kind === 'report' && isDismissedOut(shownBand)
          ? async () => {
              await $.store.delete(DISMISSED_KEY)
              await update($, band, (now: Band): Band => (now?.kind === 'report' ? { ...now, dismissed: false } : now))
            }
          : null,
      // The address is looked up in the mod's own table at the press, never read from the brief or the pane's state.
      openSettings: async (fingerprint: string) => {
        const link = settingsLink(fingerprint)
        if (link === null) throw new Error(`no System Settings pane for ${JSON.stringify(fingerprint)}`)
        try {
          const ran = await $.process.run(['/usr/bin/open', link.url], { timeoutMs: OPEN_TIMEOUT_MS })
          if (ran.exitCode !== 0) $.ui.toast(`System Settings did not open: ${ran.stderr.trim() || `open exited ${ran.exitCode}`}`)
        } catch (error) {
          $.ui.toast(`System Settings did not open: ${(error as Error).message}`)
        }
      },
    }, e.props.bodyColumns)
  })

  on('command.run', { command: 'bloodhounds' }, async $ => {
    try {
      return { text: await openPane($) }
    } catch (error) {
      return { text: `bloodhounds pane: ${(error as Error).message}` }
    }
  })

  on('session.start', async ($, e, next) => {
    await $.command.register({ name: 'bloodhounds', description: "Open the bloodhounds pane: the last scan's brief, with links" })
    let dir: string
    let root: string
    try {
      const hookEnv = await $.process.hookEnv()
      const found = (await $.env.get('BLOODHOUNDS_DATA_DIR')) || hookEnv.CLAUDE_PLUGIN_DATA
      if (!found) throw new Error('Claude Code gave no CLAUDE_PLUGIN_DATA')
      if (!hookEnv.CLAUDE_PLUGIN_ROOT) throw new Error('Claude Code gave no CLAUDE_PLUGIN_ROOT')
      dir = found
      root = hookEnv.CLAUDE_PLUGIN_ROOT
    } catch (error) {
      const reason = `no data folder: ${(error as Error).message}`
      await update($, band, (): Band => ({ kind: 'unreadable', reason }))
      await update($, pane, (): PaneView => ({ kind: 'unreadable', reason, offersScan: false }))
      return next(e)
    }
    const problem = await binaryProblem($, root, dir)
    if (problem !== null) {
      await update($, band, (): Band => ({ kind: 'unreadable', reason: problem }))
      await update($, pane, (): PaneView => ({ kind: 'unreadable', reason: problem, offersScan: false }))
      return next(e)
    }
    const findings = `${dir}/findings.json`
    let readMtimeMs: number | undefined
    let report: Report | undefined
    // refused: bloodhounds exited 2, refusing the data folder, which only the person can change.
    let brief: { kind: 'read'; brief: Brief } | { kind: 'failed'; reason: string; refused: boolean } | undefined

    const show = async (shownBand: Band, shownPane: PaneView) => {
      if (JSON.stringify(await read($, band)) !== JSON.stringify(shownBand)) await update($, band, () => shownBand)
      if (JSON.stringify(await read($, pane)) !== JSON.stringify(shownPane)) await update($, pane, () => shownPane)
    }

    // The CLI groups and ranks the findings for the pane, as it does for the brief skill.
    const readBrief = async (): Promise<typeof brief> => {
      try {
        const ran = await $.process.run([`${root}/bin/bloodhounds`, 'brief', '--json'], {
          env: { BLOODHOUNDS_DATA_DIR: dir },
          timeoutMs: BRIEF_TIMEOUT_MS,
        })
        if (ran.exitCode !== 0) {
          const reason = `bloodhounds brief --json failed: ${ran.stderr.trim() || `it exited ${ran.exitCode}`}`
          return { kind: 'failed', reason, refused: ran.exitCode === 2 }
        }
        return { kind: 'read', brief: parseBrief(ran.stdout) }
      } catch (error) {
        return { kind: 'failed', reason: `bloodhounds brief --json failed: ${(error as Error).message}`, refused: false }
      }
    }

    const poll = async () => {
      if (!(await $.fs.exists(findings))) {
        readMtimeMs = undefined
        await show({ kind: 'no-scan' }, { kind: 'no-scan' })
        return
      }
      try {
        const { mtimeMs } = await $.fs.stat(findings)
        if (mtimeMs !== readMtimeMs) {
          readMtimeMs = undefined
          report = undefined
          report = parseFindings(await $.fs.read(findings))
          // Set after a good read, so a read that failed is tried again on the next poll.
          readMtimeMs = mtimeMs
          brief = await readBrief()
        } else if (brief?.kind === 'failed' && !brief.refused) {
          // A failure can pass (a timeout, a busy data folder), so the next poll tries again. A refused data folder
          // waits for findings.json to change.
          brief = await readBrief()
        }
      } catch (error) {
        const reason = `cannot read findings.json: ${(error as Error).message}`
        await show({ kind: 'unreadable', reason }, { kind: 'unreadable', reason, offersScan: true })
        return
      }
      if (report === undefined || brief === undefined) return
      const ageHours = Math.max(0, Math.floor(((await $.clock.now()) - report.generatedAtMs) / 3_600_000))
      const { generatedAtMs: scannedAtMs, ...counts } = report
      // Read each poll, so a Dismiss pressed in another session hides this one's band within a minute.
      const dismissed = (await $.store.get(DISMISSED_KEY)) === scannedAtMs
      await show(
        { kind: 'report', ...counts, ageHours, scannedAtMs, dismissed, offersScan: brief.kind === 'read' || !brief.refused },
        brief.kind === 'read'
          ? { kind: 'brief', brief: brief.brief, ageHours }
          : { kind: 'unreadable', reason: brief.reason, offersScan: !brief.refused },
      )
    }

    await poll()
    $.clock.every(POLL_MS, poll)
    return next(e)
  })
}
