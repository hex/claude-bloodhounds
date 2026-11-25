// ABOUTME: Tests the bloodhounds band against findings.json files held in memory: what the row above the prompt shows
// ABOUTME: with no scan, an unreadable file, a fresh report and a stale one, and what its buttons run.
import type { On } from 'claude-code'
import { expect, mock, test } from 'claude-code/testing'
import type { TestBody } from 'claude-code/testing'
import { BRIEF_COMMAND, SCAN_COMMAND } from './register'

const DATA = '/data/claude-bloodhounds'
const FINDINGS = `${DATA}/findings.json`
// 2026-11-25T11:00:00Z
const SCANNED_MS = Date.UTC(2026, 10, 25, 11)
const HOUR_MS = 3_600_000
const MINUTE_MS = 60_000

const BAND = {
  plugin: 'claude-bloodhounds',
  component: 'AbovePrompt',
  props: { hasSurvey: false, isCollapsed: false, isWorking: false, maxRows: 10, bodyColumns: 120, scroll: { offset: 0, bodyRows: 9 }, view: {} },
} as const

type Doc = Record<string, unknown>

function findings(overrides: Doc = {}): Doc {
  return {
    schema: 2,
    generated_at: '2026-11-25T11:00:00Z',
    counts: { critical: 0, high: 16, medium: 72, low: 27, info: 3, new: 118, suppressed: 0, resolved: 0 },
    new_kev: [
      { cveID: 'CVE-2026-0001', possible_match: true },
      { cveID: 'CVE-2026-0002', possible_match: false },
    ],
    ...overrides,
  }
}

// findings.json's text and mtime are this world's whole state; a test changes them between polls.
function world(on: On, env: Record<string, string> = {}) {
  const state = { text: undefined as string | undefined, mtimeMs: 1, commands: [] as string[] }
  mock.env(on, env)
  on('process.hookEnv', () => ({ value: { CLAUDE_PLUGIN_DATA: DATA } }))
  on('fs.exists', (_, e) => ({ value: e.path === FINDINGS && state.text !== undefined }))
  on('fs.stat', (_, e) => {
    if (e.path !== FINDINGS || state.text === undefined) throw new Error(`ENOENT: ${e.path}`)
    return { value: { kind: 'file' as const, size: state.text.length, mtimeMs: state.mtimeMs, isLink: false } }
  })
  on('fs.read', (_, e) => {
    if (e.path !== FINDINGS || state.text === undefined) throw new Error(`ENOENT: ${e.path}`)
    return { value: state.text }
  })
  on('command.run', (_, e) => {
    state.commands.push(e.command)
    return {}
  })
  on('session.start', (_, e) => ({ cwd: e.cwd }))
  on('ui.render', ($, e) => {
    const { Text } = $.ui.resolve(e)
    return <Text>engine</Text>
  })
  const write = (doc: Doc | string) => {
    state.text = typeof doc === 'string' ? doc : JSON.stringify(doc)
    state.mtimeMs += 1
  }
  return { state, write }
}

type Seen = { text: string; color?: unknown; weight?: unknown; dimColor?: unknown }

// The band's texts as drawn now, left to right, with the props that colour them; the engine's own row is left out.
async function bandNow($: Parameters<TestBody>[0], surface: 'terminal' | 'desktop' = 'terminal', props: Doc = {}): Promise<Seen[]> {
  const ui = await $.ui.mount({ ...BAND, surface, props: { ...BAND.props, ...props } })
  const texts = await ui.findAll({ type: 'Text' })
  await ui.unmount()
  return texts
    .filter(t => t.text !== 'engine')
    .map(t => ({ text: t.text, color: t.props.color, weight: t.props.weight, dimColor: t.props.dimColor }))
}

async function start($: Parameters<TestBody>[0]) {
  await $.session.start({ cwd: '/', surface: 'terminal', isInteractive: true })
}

// 'error' is Claude Code's red and 'warning' its yellow, theme keys that follow light and dark themes.
const LABEL: Seen = { text: 'bloodhounds', color: 'error', weight: 'bold', dimColor: undefined }

// The report's whole line, which holds its styled parts and is cut at its end on a narrow terminal.
function line(text: string): Seen {
  return { text, color: undefined, weight: undefined, dimColor: undefined }
}

test('a fresh report shows open counts, new findings, new KEV entries and the age, the label in red', async ($, on) => {
  mock.clock(on, { now: SCANNED_MS + 3 * HOUR_MS + 59 * MINUTE_MS })
  const { write } = world(on)
  write(findings())
  await start($)

  for (const surface of ['terminal', 'desktop'] as const) {
    expect(await bandNow($, surface)).toEqual([
      LABEL,
      line('16 high · 72 medium · 27 low · 3 info open · 118 new · 2 new KEV entries (1 possible match) · scanned 3 h ago'),
      { text: '16 high · 72 medium · 27 low · 3 info open', color: undefined, weight: undefined, dimColor: true },
      { text: ' · 118 new', color: undefined, weight: 'bold', dimColor: undefined },
      { text: ' · 2 new KEV entries (1 possible match)', color: undefined, weight: 'bold', dimColor: false },
      { text: ' · scanned 3 h ago', color: undefined, weight: undefined, dimColor: true },
    ])
  }
})

test('the critical count alone is bold; nothing new and no new KEV entries leave only the counts and the age', async ($, on) => {
  mock.clock(on, { now: SCANNED_MS })
  const { write } = world(on)
  write(findings({ counts: { critical: 2, high: 5, medium: 0, low: 0, info: 0, new: 0, suppressed: 4, resolved: 2 }, new_kev: [] }))
  await start($)
  expect(await bandNow($)).toEqual([
    LABEL,
    line('2 critical · 5 high open · scanned 0 h ago'),
    { text: '2 critical ', color: undefined, weight: 'bold', dimColor: undefined },
    { text: '· 5 high open', color: undefined, weight: undefined, dimColor: true },
    { text: ' · scanned 0 h ago', color: undefined, weight: undefined, dimColor: true },
  ])
})

test('criticals alone read as open', async ($, on) => {
  mock.clock(on, { now: SCANNED_MS })
  const { write } = world(on)
  write(findings({ counts: { critical: 1, high: 0, medium: 0, low: 0, info: 0, new: 0, suppressed: 0, resolved: 0 }, new_kev: [] }))
  await start($)

  expect((await bandNow($))[1]?.text).toBe('1 critical open · scanned 0 h ago')
})

test('a report with nothing open says so', async ($, on) => {
  mock.clock(on, { now: SCANNED_MS })
  const { write } = world(on)
  write(findings({ counts: { critical: 0, high: 0, medium: 0, low: 0, info: 0, new: 0, suppressed: 0, resolved: 5 }, new_kev: [] }))
  await start($)

  expect((await bandNow($))[1]?.text).toBe('nothing open · scanned 0 h ago')
})

test('a scan 26 hours old shows its age in yellow at the front of the row, and the band moves the age on each minute', async ($, on) => {
  const clock = mock.clock(on, { now: SCANNED_MS + 25 * HOUR_MS + 59 * MINUTE_MS })
  const { write } = world(on)
  write(findings({ new_kev: [] }))
  await start($)
  expect((await bandNow($)).at(-1)).toEqual({ text: ' · scanned 25 h ago', color: undefined, weight: undefined, dimColor: true })

  await clock.advance(MINUTE_MS)

  const stale = await bandNow($)
  expect(stale[1]?.text).toBe('scanned 26 h ago · 16 high · 72 medium · 27 low · 3 info open · 118 new')
  expect(stale[2]).toEqual({ text: 'scanned 26 h ago · ', color: 'warning', weight: undefined, dimColor: undefined })
})

test('a new scan written while the session runs shows on the next poll', async ($, on) => {
  const clock = mock.clock(on, { now: SCANNED_MS })
  const { write } = world(on)
  await start($)
  expect((await bandNow($)).map(t => t.text)).toEqual(['bloodhounds', 'no scan yet'])

  write(findings({ new_kev: [] }))
  await clock.advance(MINUTE_MS)

  expect((await bandNow($)).slice(0, 2).map(t => t.text)).toEqual([
    'bloodhounds',
    '16 high · 72 medium · 27 low · 3 info open · 118 new · scanned 0 h ago',
  ])
})

test('Brief runs the brief skill, and Scan runs the scan when there is no report', async ($, on) => {
  mock.clock(on, { now: SCANNED_MS })
  const { state, write } = world(on)
  await start($)
  let ui = await $.ui.mount({ ...BAND, surface: 'terminal' })
  await ui.press({ key: 'scan' })
  await ui.unmount()

  write(findings())
  await $.session.start({ cwd: '/', surface: 'terminal', isInteractive: true })
  ui = await $.ui.mount({ ...BAND, surface: 'terminal' })
  await ui.press({ key: 'brief' })
  await ui.unmount()

  expect(state.commands).toEqual([SCAN_COMMAND, BRIEF_COMMAND])
})

test('findings.json of another schema is refused with what to do, never read as counts', async ($, on) => {
  mock.clock(on, { now: SCANNED_MS })
  const { write } = world(on)
  write(findings({ schema: 1 }))
  await start($)

  expect((await bandNow($)).map(t => t.text)).toEqual([
    'bloodhounds',
    'cannot read findings.json: it is schema 1, and this version reads only schema 2. Delete it and scan again',
  ])
})

test('findings.json that is not JSON, or misses a count, says what is wrong', async ($, on) => {
  const clock = mock.clock(on, { now: SCANNED_MS })
  const { write } = world(on)
  write('{"schema": 2, "coun')
  await start($)
  expect((await bandNow($))[1]?.text).toMatch(/^cannot read findings\.json: JSON Parse error/)

  const counts = { critical: 0, high: 1, medium: 0, low: 0, info: 0, suppressed: 0, resolved: 0 }
  write(findings({ counts }))
  await clock.advance(MINUTE_MS)
  expect((await bandNow($))[1]?.text).toBe('cannot read findings.json: counts.new is undefined, not a count')
})

test('BLOODHOUNDS_DATA_DIR wins over the plugin data folder, as it does for the CLI', async ($, on) => {
  mock.clock(on, { now: SCANNED_MS })
  const { write } = world(on, { BLOODHOUNDS_DATA_DIR: '/elsewhere' })
  write(findings())
  await start($)

  expect((await bandNow($)).map(t => t.text)).toEqual(['bloodhounds', 'no scan yet'])
})

test('the band yields to a survey', async ($, on) => {
  mock.clock(on, { now: SCANNED_MS })
  const { write } = world(on)
  write(findings())
  await start($)

  expect(await bandNow($, 'terminal', { hasSurvey: true })).toEqual([])
})
