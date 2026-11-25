// ABOUTME: Draws the bloodhounds pane: the last scan's brief as stacked rows, severities in colour, ids linked to their
// ABOUTME: sources. Rows stack instead of forming a table, so the pane reads at 40 columns as at 140.
import type { Elements } from 'claude-code'

import type { Brief, PaneView, Ref } from '../types'
import { RED, YELLOW, severityStyle } from './look'
import { STALE_HOURS } from './report'

type Ui = Pick<Elements['terminal'], 'Box' | 'Text' | 'Button' | 'Link'>
type Run = { brief: () => unknown; scan: () => unknown }

// A fix or a note sits under its finding, indented past the severity column.
const INDENT = 9

function plural(n: number, one: string, many: string): string {
  return `${n} ${n === 1 ? one : many}`
}

export function drawPane(ui: Ui, view: PaneView, run: Run) {
  const { Box, Text, Button } = ui
  const scan = <Button key="pane-scan" label="Scan" onPress={run.scan} />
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
        <Box>{scan}</Box>
      </Box>
    )
  }
  return (
    <Box flexDirection="column">
      {summary(ui, view.brief, view.ageHours)}
      <Box flexDirection="row" gap={1} marginTop={1}>
        <Button key="pane-brief" label="Brief" onPress={run.brief} />
        {scan}
      </Box>
      {fixFirst(ui, view.brief)}
      {homebrew(ui, view.brief)}
      {newKev(ui, view.brief)}
      {notChecked(ui, view.brief)}
      {sources(ui, view.brief)}
    </Box>
  )
}

function link(ui: Ui, ref: Ref) {
  const { Link, Text } = ui
  return ref.url === null ? <Text>{ref.label}</Text> : <Link href={ref.url} label={ref.label} />
}

function heading(ui: Ui, title: string) {
  const { Box, Text } = ui
  return (
    <Box marginTop={1}>
      <Text color={RED} weight="bold">
        {title}
      </Text>
    </Box>
  )
}

function counts(ui: Ui, open: Brief['open']) {
  const { Text } = ui
  return open.map((item, index) => (
    <Text {...severityStyle(item.severity)}>{`${index === 0 ? '' : ', '}${item.count} ${item.severity}`}</Text>
  ))
}

function summary(ui: Ui, brief: Brief, ageHours: number) {
  const { Box, Text } = ui
  const isStale = ageHours >= STALE_HOURS
  return (
    <Box flexDirection="column">
      <Text>
        {brief.open.length === 0 ? <Text>nothing</Text> : counts(ui, brief.open)}
        <Text> open</Text>
      </Text>
      <Text>
        <Text color={isStale ? YELLOW : undefined} dimColor={!isStale}>
          {`scanned ${ageHours} h ago${isStale ? ' (stale: scan again)' : ''}`}
        </Text>
        <Text dimColor>{` · ${brief.newFindings} new · ${brief.resolved} resolved · KEV ${brief.kev} · EPSS ${brief.epss}`}</Text>
      </Text>
    </Box>
  )
}

function fixFirst(ui: Ui, brief: Brief) {
  const { Box, Text } = ui
  if (brief.actions.length === 0) return null
  return (
    <Box flexDirection="column">
      {heading(ui, 'Fix first')}
      {brief.actions.map(item => (
        <Box flexDirection="column">
          <Box flexDirection="row">
            <Box flexShrink={0} width={INDENT}>
              <Text {...severityStyle(item.severity)}>{item.severity}</Text>
            </Box>
            <Box flexShrink={1}>
              <Text>
                {item.title}
                {item.isNew ? <Text weight="bold"> (new)</Text> : null}
              </Text>
            </Box>
          </Box>
          <Box flexDirection="column" paddingLeft={INDENT}>
            <Text dimColor>{item.fix}</Text>
            {item.link === null ? null : link(ui, item.link)}
          </Box>
        </Box>
      ))}
    </Box>
  )
}

function homebrew(ui: Ui, brief: Brief) {
  const { Box, Text } = ui
  if (brief.homebrew.length === 0 && brief.outdated === null) return null
  return (
    <Box flexDirection="column">
      {heading(ui, 'Homebrew advisories')}
      {brief.homebrew.map(row => (
        <Box flexDirection="column">
          <Box flexDirection="row" gap={1}>
            {link(ui, row.formula)}
            <Text>{row.version}</Text>
          </Box>
          <Box flexDirection="column" paddingLeft={2}>
            <Text>
              {counts(ui, row.open)}
              {row.kev ? (
                <Text color={RED} weight="bold">
                  {' · in KEV'}
                </Text>
              ) : null}
            </Text>
            {row.topEpss === null ? (
              <Text dimColor>top EPSS unknown</Text>
            ) : (
              <Box flexDirection="row" flexWrap="wrap" columnGap={1}>
                <Text dimColor>{`top EPSS ${(row.topEpss.score * 100).toFixed(2)}% (one CVE)`}</Text>
                {row.topEpss.cve === null ? null : link(ui, row.topEpss.cve)}
              </Box>
            )}
            {row.upgradeTo === null ? <Text dimColor>{row.fix}</Text> : <Text>{`upgrade to ${row.upgradeTo}: ${row.upgrade}`}</Text>}
          </Box>
        </Box>
      ))}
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

function newKev(ui: Ui, brief: Brief) {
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
      {heading(ui, 'New in KEV')}
      <Text>{line}</Text>
      {matches.map(match => (
        <Box flexDirection="row" flexWrap="wrap" columnGap={1} paddingLeft={2}>
          {link(ui, match.cve)}
          <Text dimColor>{`${match.vendor} ${match.product}, matched on ${match.matchedOn.join(', ')}`}</Text>
        </Box>
      ))}
    </Box>
  )
}

function notChecked(ui: Ui, brief: Brief) {
  const { Box, Text } = ui
  if (brief.unknown.length === 0) return null
  return (
    <Box flexDirection="column">
      {heading(ui, 'Not checked')}
      {brief.unknown.map(item => (
        <Box flexDirection="column">
          <Text>{`${item.title}.`}</Text>
          <Box paddingLeft={2}>
            <Text dimColor>{item.fix}</Text>
          </Box>
        </Box>
      ))}
    </Box>
  )
}

function sources(ui: Ui, brief: Brief) {
  const { Box, Text } = ui
  return (
    <Box flexDirection="column">
      {heading(ui, 'Sources')}
      <Box flexDirection="row" flexWrap="wrap" columnGap={2}>
        {brief.sources.map(source => link(ui, source))}
      </Box>
      <Text dimColor>{`Full report: ${brief.report}`}</Text>
    </Box>
  )
}
