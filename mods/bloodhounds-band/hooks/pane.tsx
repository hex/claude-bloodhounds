// ABOUTME: Draws the bloodhounds pane: the last scan's brief as tables under ruled headings, severities as filled
// ABOUTME: badges, ids linked to their sources. Every colour is a Claude Code theme key, so it follows the light and dark themes.
import type { Elements, RenderChildren } from 'claude-code'

import type { Action, Brief, Briefing, Check, Coverage, FormulaRow, PaneView, Ref } from '../types'
import { ACTION, ON_FILL, RED, RULE, YELLOW, severityBadge, severityStyle } from './look'
import { SEVERITIES, STALE_HOURS } from './report'

type Ui = Pick<Elements['terminal'], 'Box' | 'Text' | 'Button' | 'Link'>
type Run = {
  brief: () => unknown
  scan: () => unknown
  suppress: (what: string) => unknown
  upgrade: (formula: string) => unknown
  openSettings: (fingerprint: string) => unknown
  // Brings back a band Dismiss hid; null while the band is not hidden that way.
  showBand: (() => unknown) | null
}

// The badge column of the Fix first table: the widest badge, " CRITICAL ", and a space.
const BADGE_COLUMN = 11
// The formula table's columns: one per severity, and the top EPSS score.
const COUNT_COLUMN = 5
const EPSS_COLUMN = 7
// The severity columns' headings, short enough for COUNT_COLUMN.
const SHORT: Record<(typeof SEVERITIES)[number], string> = { critical: 'crit', high: 'high', medium: 'med', low: 'low', info: 'info' }

function plural(n: number, one: string, many: string): string {
  return `${n} ${n === 1 ? one : many}`
}

export function drawPane(ui: Ui, surface: string, view: PaneView, run: Run, bodyColumns: number) {
  const { Box, Text } = ui
  // The brief keeps a column clear on each side of the pane's frame.
  const columns = bodyColumns - 2
  const scan = actionButton(ui, surface, 'pane-scan', 'Scan', run.scan)
  if (view === null) return <Text dimColor>Reading the last scan.</Text>
  if (view.kind === 'no-scan') {
    return (
      <Box flexDirection="column" gap={1}>
        <Text>No scan yet. A scan takes about a minute and changes nothing on this Mac.</Text>
        <Box>{scan}</Box>
      </Box>
    )
  }
  if (view.kind === 'unreadable') {
    return (
      <Box flexDirection="column" gap={1}>
        <Text>{view.reason}</Text>
        {view.offersScan ? <Box>{scan}</Box> : null}
      </Box>
    )
  }
  return (
    <Box flexDirection="column" paddingX={1}>
      {summary(ui, view.brief, view.ageHours)}
      <Box flexDirection="row" gap={1} marginTop={1}>
        {actionButton(ui, surface, 'pane-brief', 'Brief', run.brief)}
        {scan}
        {run.showBand === null ? null : actionButton(ui, surface, 'show-band', 'Show band', run.showBand)}
      </Box>
      {fixFirst(ui, surface, view.brief, columns, run)}
      {homebrew(ui, surface, view.brief, columns, run)}
      {newKev(ui, view.brief, columns)}
      {zeroWire(ui, view.brief, columns)}
      {coverage(ui, 'Not checked', view.brief.unknown, columns)}
      {coverage(ui, 'Checked with gaps', view.brief.partial, columns)}
      {sources(ui, view.brief, columns)}
    </Box>
  )
}

function link(ui: Ui, ref: Ref) {
  const { Link, Text } = ui
  return ref.url === null ? <Text>{ref.label}</Text> : <Link href={ref.url} label={ref.label} />
}

// A thin line across the pane; a Box narrower than the pane cuts it at its edge.
function rule(ui: Ui, columns: number) {
  const { Text } = ui
  return (
    <Text color={RULE} wrap="truncate-end">
      {'─'.repeat(columns)}
    </Text>
  )
}

// A section's title in red, then a rule to the pane's edge.
function heading(ui: Ui, title: string, columns: number) {
  const ruleColumns = Math.max(0, columns - title.length - 1)
  const { Box, Text } = ui
  return (
    <Box flexDirection="row" gap={1} marginTop={1}>
      <Box flexShrink={0}>
        <Text color={RED} weight="bold">
          {title}
        </Text>
      </Box>
      <Box flexShrink={1}>{rule(ui, ruleColumns)}</Box>
    </Box>
  )
}

function columnHeading(ui: Ui, label: string) {
  const { Text } = ui
  return (
    <Text color={RULE} weight="bold">
      {label}
    </Text>
  )
}

function badge(ui: Ui, severity: string) {
  const { Text } = ui
  return <Text {...severityBadge(severity)}>{` ${severity.toUpperCase()} `}</Text>
}

function summary(ui: Ui, brief: Brief, ageHours: number) {
  const { Box, Text } = ui
  const isStale = ageHours >= STALE_HOURS
  return (
    <Box flexDirection="column">
      <Box flexDirection="row" flexWrap="wrap" columnGap={1}>
        {brief.open.length === 0 ? (
          <Text backgroundColor="success" color={ON_FILL} weight="bold">
            {' nothing open '}
          </Text>
        ) : (
          brief.open.map(item => <Text {...severityBadge(item.severity)}>{` ${item.count} ${item.severity.toUpperCase()} `}</Text>)
        )}
      </Box>
      <Box marginTop={1}>
        <Text>
          <Text color={isStale ? YELLOW : undefined} dimColor={!isStale}>
            {`scanned ${ageHours} h ago${isStale ? ' (stale: scan again)' : ''}`}
          </Text>
          <Text dimColor>{` · ${brief.newFindings} new · ${brief.resolved} resolved`}</Text>
        </Text>
      </Box>
      <Text dimColor>{`KEV ${brief.kev} · EPSS ${brief.epss} · Zero Wire ${brief.zeroWire.status}`}</Text>
    </Box>
  )
}

// A button in Claude Code's blue. The terminal draws it plain, its brackets in the blue with the label; another surface
// draws its own button.
export function actionButton(ui: Pick<Ui, 'Button' | 'Text'>, surface: string, key: string, label: string, onPress: () => unknown) {
  const { Button, Text } = ui
  if (surface !== 'terminal') return <Button key={key} label={label} onPress={onPress} />
  return (
    <Button key={key} label={label} plain onPress={onPress}>
      <Text color={ACTION}>{`[ ${label} ]`}</Text>
    </Button>
  )
}

// Opens the System Settings pane the fix names, where the person makes the change.
function settingsButton(ui: Ui, surface: string, item: Action, run: Run) {
  if (item.settings === null) return null
  const { fingerprint } = item
  return actionButton(ui, surface, `settings:${fingerprint}`, 'Open Settings', () => run.openSettings(fingerprint))
}

// Hands one finding, or with "formula <name>" a formula's advisories, to the suppress skill, which asks for the days and
// the reason.
function suppressButton(ui: Ui, surface: string, what: string | null, run: Run) {
  if (what === null) return null
  return actionButton(ui, surface, `suppress:${what}`, 'Suppress', () => run.suppress(what))
}

function fixFirst(ui: Ui, surface: string, brief: Brief, columns: number, run: Run) {
  const { Box, Text } = ui
  if (brief.actions.length === 0) return null
  return (
    <Box flexDirection="column">
      {heading(ui, 'Fix first', columns)}
      <Box flexDirection="row">
        <Box flexShrink={0} width={BADGE_COLUMN}>
          {columnHeading(ui, 'Severity')}
        </Box>
        {columnHeading(ui, 'Finding and fix')}
      </Box>
      {brief.actions.map(item => (
        <Box flexDirection="column">
          {rule(ui, columns)}
          <Box flexDirection="row">
            <Box flexShrink={0} width={BADGE_COLUMN}>
              {badge(ui, item.severity)}
            </Box>
            <Box flexDirection="column" flexShrink={1}>
              <Text>
                <Text weight="bold">{item.title}</Text>
                {item.isNew ? ' ' : null}
                {item.isNew ? (
                  <Text backgroundColor="claude" color={ON_FILL} weight="bold">
                    {' NEW '}
                  </Text>
                ) : null}
              </Text>
              <Text dimColor>{item.fix}</Text>
              {item.link === null ? null : link(ui, item.link)}
              {item.settings?.askIt ? (
                <Text dimColor>If your organisation manages this Mac, ask its IT team before you turn this off.</Text>
              ) : null}
              <Box flexDirection="row" flexWrap="wrap" columnGap={1}>
                {settingsButton(ui, surface, item, run)}
                {suppressButton(ui, surface, item.suppressAs, run)}
              </Box>
            </Box>
          </Box>
        </Box>
      ))}
    </Box>
  )
}

// One cell of the formula table, its text against the cell's right edge.
function cell(ui: Ui, width: number, content: RenderChildren) {
  const { Box } = ui
  return (
    <Box flexShrink={0} width={width} justifyContent="flex-end">
      {content}
    </Box>
  )
}

function formulaRow(ui: Ui, surface: string, row: FormulaRow, shown: readonly string[], columns: number, run: Run) {
  const { Box, Text } = ui
  const name = row.name
  return (
    <Box flexDirection="column">
      {rule(ui, columns)}
      <Box flexDirection="row">
        <Box flexDirection="row" flexGrow={1} flexShrink={1} flexWrap="wrap" columnGap={1}>
          {link(ui, row.formula)}
          <Text dimColor>{row.version}</Text>
          {row.kev ? (
            <Text backgroundColor={RED} color={ON_FILL} weight="bold">
              {' IN KEV '}
            </Text>
          ) : null}
        </Box>
        {shown.map(severity => {
          const count = row.open.find(item => item.severity === severity)?.count ?? 0
          return cell(ui, COUNT_COLUMN, count === 0 ? <Text color={RULE}>·</Text> : <Text weight="bold">{`${count}`}</Text>)
        })}
        {cell(
          ui,
          EPSS_COLUMN,
          row.topEpss === null ? <Text dimColor>n/a</Text> : <Text>{`${(row.topEpss.score * 100).toFixed(2)}%`}</Text>,
        )}
      </Box>
      <Box flexDirection="row" flexWrap="wrap" columnGap={1} paddingLeft={2}>
        {row.topEpss?.cve == null ? null : link(ui, row.topEpss.cve)}
        {row.upgradeTo === null ? (
          <Text dimColor>{row.fix}</Text>
        ) : (
          <Text>
            <Text color="success" weight="bold">{`upgrade to ${row.upgradeTo}`}</Text>
            <Text dimColor>{`: ${row.upgrade}`}</Text>
          </Text>
        )}
        {row.briefings.map(briefing => link(ui, briefing))}
      </Box>
      {name === null ? null : (
        <Box flexDirection="row" flexWrap="wrap" columnGap={1} paddingLeft={2}>
          {row.upgradeTo === null ? null : actionButton(ui, surface, `upgrade:${name}`, 'Upgrade', () => run.upgrade(name))}
          {suppressButton(ui, surface, `formula ${name}`, run)}
        </Box>
      )}
    </Box>
  )
}

function homebrew(ui: Ui, surface: string, brief: Brief, columns: number, run: Run) {
  const { Box, Text } = ui
  if (brief.homebrew.length === 0 && brief.outdated === null) return null
  const shown = SEVERITIES.filter(severity => brief.homebrew.some(row => row.open.some(item => item.severity === severity)))
  return (
    <Box flexDirection="column">
      {heading(ui, 'Homebrew advisories', columns)}
      {brief.homebrew.length === 0 ? null : (
        <Box flexDirection="column">
          <Box flexDirection="row">
            <Box flexGrow={1} flexShrink={1}>
              {columnHeading(ui, 'Formula')}
            </Box>
            {shown.map(severity => cell(ui, COUNT_COLUMN, <Text {...severityStyle(severity)}>{SHORT[severity]}</Text>))}
            {cell(ui, EPSS_COLUMN, columnHeading(ui, 'EPSS'))}
          </Box>
          {brief.homebrew.map(row => formulaRow(ui, surface, row, shown, columns, run))}
          {rule(ui, columns)}
          <Text dimColor>EPSS is the highest score of any one CVE: its chance of exploitation in the next 30 days.</Text>
        </Box>
      )}
      {brief.shared.map(shared => {
        const [only, ...more] = shared.cves
        return only !== undefined && more.length === 0 ? (
          <Box flexDirection="row" flexWrap="wrap" columnGap={1} marginTop={1}>
            {link(ui, only)}
            <Text dimColor>{`is in ${shared.formulae.join(' and ')}: one vulnerability, listed once per formula.`}</Text>
          </Box>
        ) : (
          <Box marginTop={1}>
            <Text dimColor>
              {`${shared.cves.length} CVEs are in ${shared.formulae.join(' and ')}: each is one vulnerability, listed once per formula.`}
            </Text>
          </Box>
        )
      })}
      {brief.outdated === null ? null : (
        <Box marginTop={1}>
          <Text dimColor>{`${brief.outdated}.`}</Text>
        </Box>
      )}
    </Box>
  )
}

function newKev(ui: Ui, brief: Brief, columns: number) {
  const { Box, Text } = ui
  const { count, matches } = brief.newKev
  const line =
    count === 0
      ? brief.kev === 'unavailable'
        ? 'Unknown: the KEV catalog is unavailable.'
        : 'None since the last scan.'
      : matches.length === 0
        ? `${plural(count, 'entry', 'entries')} since the last scan; none matches an app or formula here.`
        : `${plural(count, 'entry', 'entries')} since the last scan; ${plural(matches.length, 'possible match', 'possible matches')}. Brief checks each against the installed version.`
  return (
    <Box flexDirection="column">
      {heading(ui, 'New in KEV', columns)}
      <Text>{line}</Text>
      {matches.map(match => (
        <Box flexDirection="column">
          {rule(ui, columns)}
          <Box flexDirection="row" flexWrap="wrap" columnGap={1}>
            {link(ui, match.cve)}
            <Text dimColor>{`${match.vendor} ${match.product}, matched on ${match.matchedOn.join(', ')}`}</Text>
          </Box>
        </Box>
      ))}
    </Box>
  )
}

// A check's verdict in words, after its CVE id, with the age of an old cached record that gave it: affected in the error
// colour, the others dim.
function checkRow(ui: Ui, check: Check) {
  const { Box, Text } = ui
  const formula = check.installed === null ? check.formula : `${check.formula} ${check.installed}`
  const age = check.recordAgeHours === null ? '' : `, from a record cached ${check.recordAgeHours.toFixed(1)} h before the scan`
  const verdict = (() => {
    switch (check.verdict) {
      case 'fixed':
        return check.fixedIn === null
          ? `fixed here per OSV's Bitnami record: ${formula} is outside every affected range`
          : `fixed here per OSV's Bitnami record: ${formula} is at or past ${check.fixedIn}`
      case 'affected':
        return check.fixedIn === null ? `affected: ${formula}` : `affected: ${formula} is below ${check.fixedIn}`
      case 'unverified':
        return `could not verify ${check.formula}: ${check.reasonLabel}`
    }
  })()
  const words = verdict + age
  return (
    <Box flexDirection="row" flexWrap="wrap" columnGap={1} paddingLeft={2}>
      {link(ui, check.cve)}
      {check.verdict === 'affected' ? <Text color="error">{words}</Text> : <Text dimColor>{words}</Text>}
    </Box>
  )
}

// What concerns this Mac in a briefing: the CVEs it shares with formulae here, the names its tags matched that no check
// covers, and each check of a formula its tags name against one of its CVE ids.
function briefingRow(ui: Ui, item: Briefing, columns: number) {
  const { Box, Text } = ui
  const concern = [
    ...(item.foundCves.length > 0 ? [`in ${item.formulae.join(' and ')}`] : []),
    ...(item.possibleMatch.length > 0 ? [`possible match: ${item.possibleMatch.join(', ')}`] : []),
    `reviewed ${item.lastReviewed}`,
  ].join(' · ')
  return (
    <Box flexDirection="column">
      {rule(ui, columns)}
      {link(ui, item.briefing)}
      <Box flexDirection="row" flexWrap="wrap" columnGap={1} paddingLeft={2}>
        {item.foundCves.map(cve => link(ui, cve))}
        <Text dimColor>{concern}</Text>
      </Box>
      {item.checks.map(check => checkRow(ui, check))}
    </Box>
  )
}

function zeroWire(ui: Ui, brief: Brief, columns: number) {
  const { Box, Text } = ui
  const { status, briefings } = brief.zeroWire
  return (
    <Box flexDirection="column">
      {heading(ui, 'Zero Wire', columns)}
      {status === 'unavailable' ? <Text>Unknown: the Zero Wire feed is unavailable.</Text> : null}
      {status !== 'unavailable' && briefings.length === 0 ? <Text>No briefing concerns this Mac.</Text> : null}
      {briefings.map(item => briefingRow(ui, item, columns))}
    </Box>
  )
}

// A section of coverage findings under title, each its title and fix, or nothing when there are none.
function coverage(ui: Ui, title: string, items: readonly Coverage[], columns: number) {
  const { Box, Text } = ui
  if (items.length === 0) return null
  return (
    <Box flexDirection="column">
      {heading(ui, title, columns)}
      {items.map((item, index) => (
        <Box flexDirection="column">
          {index === 0 ? null : rule(ui, columns)}
          <Text weight="bold">{`${item.title}.`}</Text>
          <Text dimColor>{item.fix}</Text>
        </Box>
      ))}
    </Box>
  )
}

function sources(ui: Ui, brief: Brief, columns: number) {
  const { Box, Text } = ui
  return (
    <Box flexDirection="column">
      {heading(ui, 'Sources', columns)}
      <Box flexDirection="row" flexWrap="wrap" columnGap={2}>
        {brief.sources.map(source => link(ui, source))}
      </Box>
      <Text dimColor>{`Full report: ${brief.report}`}</Text>
    </Box>
  )
}
