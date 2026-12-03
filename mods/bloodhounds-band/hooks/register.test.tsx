// ABOUTME: Tests the bloodhounds band and pane against findings.json and brief --json output held in memory: what each
// ABOUTME: shows with no scan, an unreadable file, a fresh report and a stale one, and what their buttons and command run.
import type { On } from 'claude-code'
import { expect, mock, test } from 'claude-code/testing'
import type { TestBody } from 'claude-code/testing'
import { BRIEF_COMMAND, PANE_COMMAND, PANE_ID, SCAN_COMMAND, SUPPRESS_COMMAND, UPGRADE_COMMAND } from './register'

const DATA = '/data/claude-bloodhounds'
const ROOT = '/plugins/claude-bloodhounds'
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

const NVD = 'https://nvd.nist.gov/vuln/detail/'
const APPLE = 'https://support.apple.com/en-us/100100'

// bloodhounds brief --json output shaped as internal/brief prints it: Remote Login on, a pending macOS update,
// the firewall off, examplelib upgradable, otherlib in KEV with no newer version, one CVE in both, one possible KEV match,
// and three Zero Wire briefings: one sharing a CVE with examplelib, one a possible match, and one whose tags name node
// and brotli, checked against OSV's Bitnami ranges.
const ZERO_WIRE = 'https://radar.cloudflare.com/zero-wire/'
// A Zero Wire briefing whose tags name brotli and node, each checked against its CVE id in OSV's Bitnami ranges.
const NODE2SHELL = {
  slug: 'node2shell', title: 'node2shell', url: ZERO_WIRE + 'node2shell', last_reviewed: '2026-11-17',
  found_cves: [], formulae: [], matched_on: ['formula:brotli', 'formula:node'], possible_match: [], checks: [
    { formula: 'brotli', installed: '1.2.0', cve: { cve: 'CVE-2099-0601', url: NVD + 'CVE-2099-0601' },
      verdict: 'unverified', fixed_in: null, reason: 'no-bitnami-record',
      reason_label: 'OSV has no Bitnami record of this formula for the CVE', record_age_hours: null },
    { formula: 'node', installed: '26.12.0', cve: { cve: 'CVE-2099-0601', url: NVD + 'CVE-2099-0601' },
      verdict: 'affected', fixed_in: '26.12.1', reason: null, reason_label: null, record_age_hours: 30 },
    { formula: 'node', installed: '26.12.0', cve: { cve: 'CVE-2099-0602', url: NVD + 'CVE-2099-0602' },
      verdict: 'fixed', fixed_in: '26.11.0', reason: null, reason_label: null, record_age_hours: 21 },
  ],
}
const BRIEF = {
  version: 2,
  generated_at: '2026-11-25T11:00:00Z',
  age_hours: 1,
  stale: false,
  counts: { critical: 0, high: 3, medium: 3, low: 2, info: 2, new: 10, suppressed: 0, resolved: 0 },
  kev: 'fresh',
  epss: 'fresh',
  zero_wire: { status: 'fresh', briefings: [
    { slug: 'examplelib-flaw', title: 'Examplelib flaw', url: ZERO_WIRE + 'examplelib-flaw', last_reviewed: '2026-11-19',
      found_cves: [{ cve: 'CVE-2099-0504', url: NVD + 'CVE-2099-0504' }], formulae: ['examplelib'], matched_on: [],
      checks: [], possible_match: [] },
    { slug: 'widget-flaw', title: 'Widget flaw', url: ZERO_WIRE + 'widget-flaw', last_reviewed: '2026-11-18',
      found_cves: [], formulae: [], matched_on: ['app:Widget Viewer'], checks: [], possible_match: ['app:Widget Viewer'] },
    NODE2SHELL,
  ] },
  actions: [
    { fingerprint: 'sharing:remote_login', severity: 'high', title: 'Remote Login (ssh) is on',
      fix: 'Turn it off in System Settings > General > Sharing if you do not use it.', is_new: true, network: true, link: null },
    { fingerprint: 'os-update:macOS 27.0.1', severity: 'high', title: 'macOS 27.0.1 is available',
      fix: 'Install it from System Settings > General > Software Update.', is_new: false, network: false,
      link: { label: 'Apple security releases', url: APPLE } },
    { fingerprint: 'posture:firewall:off', severity: 'medium', title: 'The application firewall is off',
      fix: 'Turn on the firewall in System Settings > Network > Firewall.', is_new: true, network: false, link: null },
  ],
  homebrew: [
    { formula: 'examplelib', version: '1.0.0', url: 'https://formulae.brew.sh/formula/examplelib',
      severities: { high: 1, low: 1 }, worst: 'high', advisories: 2, cves: 2, kev: false,
      top_epss: { score: 0.04, cve: 'CVE-2099-0504', url: NVD + 'CVE-2099-0504' },
      upgrade_to: '1.0.3', upgrade: '1 fixed by the upgrade, 1 fix unverified', fix: null,
      briefings: [{ label: 'Examplelib flaw', url: ZERO_WIRE + 'examplelib-flaw' }] },
    { formula: 'otherlib', version: '2.0.0', url: 'https://formulae.brew.sh/formula/otherlib',
      severities: { medium: 1, low: 1 }, worst: 'medium', advisories: 2, cves: 1, kev: true,
      top_epss: { score: 0.0123, cve: 'CVE-2099-0502', url: NVD + 'CVE-2099-0502' },
      upgrade_to: null, upgrade: null, fix: 'Homebrew has no newer version of otherlib yet. Remove it if you do not need it.',
      briefings: [] },
  ],
  shared: [{ formulae: ['examplelib', 'otherlib'], cves: [{ cve: 'CVE-2099-0502', url: NVD + 'CVE-2099-0502' }] }],
  outdated: '1 Homebrew formulae and 0 casks are outdated',
  new_kev: { count: 1, matches: [{ cve: 'CVE-2099-0501', url: 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=CVE-2099-0501',
    vendor: 'Examplesoft', product: 'examplelib', matched_on: ['formula:examplelib'] }] },
  unknown: [{ title: 'brew vulns did not check every formula', fix: 'Run brew vulns again.' }],
  partial: [{ title: 'Checked apps but skipped some items', fix: 'Check those items yourself.' }],
  report: '~/data/report.md',
  sources: [
    { label: 'CISA KEV catalog', url: 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog' },
    { label: 'FIRST EPSS', url: 'https://www.first.org/epss/' },
    { label: 'OSV', url: 'https://osv.dev' },
    { label: 'Apple security releases', url: APPLE },
    { label: 'Cloudflare Radar Zero Wire', url: 'https://radar.cloudflare.com/zero-wire' },
  ],
}

// /bloodhounds as typed at the prompt.
const TYPED = { command: PANE_COMMAND, args: '', origin: { kind: 'composer' }, presentation: { isFullscreen: true, columns: 120 } } as const

const PANE = {
  plugin: 'claude-bloodhounds',
  component: 'Pane',
  requestId: PANE_ID,
  props: { title: 'bloodhounds', isFocused: false, bodyColumns: 40, placement: 'dock', scroll: { offset: 0, bodyRows: 30 }, view: {} },
} as const

function findings(overrides: Doc = {}): Doc {
  return {
    schema: 3,
    generated_at: '2026-11-25T11:00:00Z',
    counts: { critical: 0, high: 16, medium: 72, low: 27, info: 3, new: 118, suppressed: 0, resolved: 0 },
    new_kev: [
      { cveID: 'CVE-2026-0001', possible_match: true },
      { cveID: 'CVE-2026-0002', possible_match: false },
    ],
    findings: [],
    ...overrides,
  }
}

type Run = { argv: readonly string[]; env: Record<string, string> | undefined }
type Opened = { id: string; title: string | undefined }

// findings.json's text and mtime, and what brief --json prints, are this world's whole state; a test changes them
// between polls. It records the commands run, the processes started and the panes opened.
function world(on: On, env: Record<string, string> = {}, store: Record<string, unknown> = {}) {
  const state = {
    text: undefined as string | undefined,
    mtimeMs: 1,
    commands: [] as string[],
    brief: { exitCode: 0, stdout: JSON.stringify(BRIEF), stderr: '' },
    runs: [] as Run[],
    opened: [] as Opened[],
    placed: { isPlaced: true } as { isPlaced: true } | { isPlaced: false; reason: string },
    toasts: [] as string[],
    // A process.run hook that throws is skipped, so open rejects as a call nothing answers does.
    openFails: false,
    // How many reads of findings.json fail before one answers.
    readFails: 0,
    hookEnv: { CLAUDE_PLUGIN_DATA: DATA, CLAUDE_PLUGIN_ROOT: ROOT } as Record<string, string>,
    // Whether bin/bloodhounds is there, and what its data-dir run at load answers, or 'cannot start' for a run that
    // rejects; data-dir runs are kept apart from the brief and open runs the other tests count.
    isBinaryMissing: false,
    isExistsRefused: false,
    dataDir: { exitCode: 0, stdout: `${DATA}\n`, stderr: '' } as { exitCode: number; stdout: string; stderr: string } | 'cannot start' | { rejectsAfterMs: number },
    dataDirRuns: [] as (Run & { timeoutMs?: number })[],
    // The test's mocked clock, for a data-dir run that takes as long as the mod waits.
    clock: undefined as { advance(ms: number): Promise<unknown> } | undefined,
  }
  mock.env(on, env)
  mock.store(on, store)
  on('process.hookEnv', () => ({ value: state.hookEnv }))
  on('process.run', async (_, e) => {
    if (e.argv[1] === 'data-dir') {
      state.dataDirRuns.push({ argv: e.argv, env: e.init?.env, timeoutMs: e.init?.timeoutMs })
      if (typeof state.dataDir === 'object' && 'rejectsAfterMs' in state.dataDir) {
        await state.clock?.advance(state.dataDir.rejectsAfterMs)
        throw new Error('aborted: still running')
      }
      // A process.run hook that throws is skipped, so the run rejects as one that cannot start does.
      if (state.dataDir === 'cannot start') throw new Error('bloodhounds could not start')
      return { value: { ...(state.dataDir as { exitCode: number; stdout: string; stderr: string }), isStdoutTruncated: false, isStderrTruncated: false } }
    }
    state.runs.push({ argv: e.argv, env: e.init?.env })
    if (e.argv[0] === '/usr/bin/open' && state.openFails) throw new Error('open could not start')
    return { value: { ...state.brief, isStdoutTruncated: false, isStderrTruncated: false } }
  })
  on('command.register', (_, e) => ({ value: { command: e.name } }))
  on('ui.open', (_, e) => {
    state.opened.push({ id: e.id, title: e.title })
    return { value: state.placed }
  })
  on('ui.toast', (_, e) => {
    state.toasts.push(e.text)
    return { value: undefined }
  })
  on('fs.exists', (_, e) => {
    // A hook that throws is skipped, so the check rejects as one nothing answers does.
    if (e.path === `${ROOT}/bin/bloodhounds` && state.isExistsRefused) throw new Error('refused')
    return {
      value: e.path === `${ROOT}/bin/bloodhounds` ? !state.isBinaryMissing : e.path === FINDINGS && state.text !== undefined,
    }
  })
  on('fs.stat', (_, e) => {
    if (e.path !== FINDINGS || state.text === undefined) throw new Error(`ENOENT: ${e.path}`)
    return { value: { kind: 'file' as const, size: state.text.length, mtimeMs: state.mtimeMs, isLink: false } }
  })
  on('fs.read', (_, e) => {
    if (e.path !== FINDINGS || state.text === undefined) throw new Error(`ENOENT: ${e.path}`)
    if (state.readFails > 0) {
      state.readFails -= 1
      // A hook that throws is skipped, so the read fails as one nothing answers does.
      throw new Error('the disk did not answer')
    }
    return { value: state.text }
  })
  on('command.run', (_, e) => {
    state.commands.push(e.args === '' ? e.command : `${e.command} ${e.args}`)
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

// A button's own drawing on the terminal, its label in brackets; the tests read buttons by their labels instead.
const BUTTON_FACE = /^\[ .+ \]$/

type Seen = { text: string; color?: unknown; weight?: unknown; dimColor?: unknown; italic?: unknown; backgroundColor?: unknown }

// The band's texts as drawn now, left to right, with the props that colour them; the engine's own row is left out.
async function bandNow($: Parameters<TestBody>[0], surface: 'terminal' | 'desktop' = 'terminal', props: Doc = {}): Promise<Seen[]> {
  const ui = await $.ui.mount({ ...BAND, surface, props: { ...BAND.props, ...props } })
  const texts = await ui.findAll({ type: 'Text' })
  await ui.unmount()
  return texts
    .filter(t => t.text !== 'engine' && !BUTTON_FACE.test(t.text))
    .map(t => ({ text: t.text, color: t.props.color, weight: t.props.weight, dimColor: t.props.dimColor, italic: t.props.italic }))
}

async function start($: Parameters<TestBody>[0]) {
  await $.session.start({ cwd: '/', surface: 'terminal', isInteractive: true })
}

// 'error' is Claude Code's red and 'warning' its yellow, theme keys that follow light and dark themes.
const LABEL: Seen = { text: '◉ bloodhounds', color: 'error', weight: 'bold', dimColor: undefined }
// The rule between the label and what the band says.
const SEPARATOR: Seen = { text: '│', color: 'subtle', weight: undefined, dimColor: undefined }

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
      SEPARATOR,
      line('16 high · 72 medium · 27 low · 3 info open · 118 new · 2 new KEV entries (1 possible match) · scanned 3 h ago'),
      { text: '16 high', color: undefined, weight: undefined, dimColor: undefined },
      { text: '16', color: undefined, weight: 'bold', dimColor: undefined },
      { text: ' high', color: 'error', weight: undefined, dimColor: undefined },
      { text: ' · 72 medium', color: undefined, weight: undefined, dimColor: undefined },
      { text: ' · ', color: undefined, weight: undefined, dimColor: true },
      { text: '72', color: undefined, weight: 'bold', dimColor: undefined },
      { text: ' medium', color: 'warning', weight: undefined, dimColor: undefined },
      { text: ' · 27 low', color: undefined, weight: undefined, dimColor: undefined },
      { text: ' · ', color: undefined, weight: undefined, dimColor: true },
      { text: '27', color: undefined, weight: 'bold', dimColor: undefined },
      { text: ' low', color: undefined, weight: undefined, dimColor: true },
      { text: ' · 3 info', color: undefined, weight: undefined, dimColor: undefined },
      { text: ' · ', color: undefined, weight: undefined, dimColor: true },
      { text: '3', color: undefined, weight: 'bold', dimColor: undefined },
      { text: ' info', color: undefined, weight: undefined, dimColor: true },
      { text: ' open', color: undefined, weight: undefined, dimColor: true },
      { text: ' · 118 new', color: undefined, weight: 'bold', dimColor: undefined },
      { text: ' · 2 new KEV entries (1 possible match)', color: undefined, weight: 'bold', dimColor: false, italic: true },
      { text: ' · scanned 3 h ago', color: undefined, weight: undefined, dimColor: true },
    ])
  }
})

test('each count has its number bold and its severity in colour; nothing new and no new KEV entries leave only the counts and the age', async ($, on) => {
  mock.clock(on, { now: SCANNED_MS })
  const { write } = world(on)
  write(findings({ counts: { critical: 2, high: 5, medium: 0, low: 0, info: 0, new: 0, suppressed: 4, resolved: 2 }, new_kev: [] }))
  await start($)
  expect(await bandNow($)).toEqual([
    LABEL,
    SEPARATOR,
    line('2 critical · 5 high open · scanned 0 h ago'),
    { text: '2 critical', color: undefined, weight: undefined, dimColor: undefined },
    { text: '2', color: undefined, weight: 'bold', dimColor: undefined },
    { text: ' critical', color: 'error', weight: 'bold', dimColor: undefined },
    { text: ' · 5 high', color: undefined, weight: undefined, dimColor: undefined },
    { text: ' · ', color: undefined, weight: undefined, dimColor: true },
    { text: '5', color: undefined, weight: 'bold', dimColor: undefined },
    { text: ' high', color: 'error', weight: undefined, dimColor: undefined },
    { text: ' open', color: undefined, weight: undefined, dimColor: true },
    { text: ' · scanned 0 h ago', color: undefined, weight: undefined, dimColor: true },
  ])
})

test('criticals alone read as open', async ($, on) => {
  mock.clock(on, { now: SCANNED_MS })
  const { write } = world(on)
  write(findings({ counts: { critical: 1, high: 0, medium: 0, low: 0, info: 0, new: 0, suppressed: 0, resolved: 0 }, new_kev: [] }))
  await start($)

  expect((await bandNow($))[2]?.text).toBe('1 critical open · scanned 0 h ago')
})

test('a stale report with nothing open says so', async ($, on) => {
  mock.clock(on, { now: SCANNED_MS + 26 * HOUR_MS })
  const { write } = world(on)
  write(findings({ counts: { critical: 0, high: 0, medium: 0, low: 0, info: 0, new: 0, suppressed: 0, resolved: 5 }, new_kev: [] }))
  await start($)

  expect((await bandNow($))[2]?.text).toBe('scanned 26 h ago · nothing open')
})

test('the band hides while nothing needs a look: nothing new, no critical, no possible KEV match, a scan under 26 h old', async ($, on) => {
  const quiet = { critical: 0, high: 16, medium: 72, low: 27, info: 3, new: 0, suppressed: 0, resolved: 0 }
  const clock = mock.clock(on, { now: SCANNED_MS + 25 * HOUR_MS })
  const { write } = world(on)
  write(findings({ counts: quiet, new_kev: [{ cveID: 'CVE-2026-0002', possible_match: false }] }))
  await start($)
  expect(await bandNow($)).toEqual([])

  write(findings({ counts: { ...quiet, new: 1 }, new_kev: [] }))
  await clock.advance(MINUTE_MS)
  expect((await bandNow($))[2]?.text).toBe('16 high · 72 medium · 27 low · 3 info open · 1 new · scanned 25 h ago')

  write(findings({ counts: { ...quiet, critical: 1 }, new_kev: [] }))
  await clock.advance(MINUTE_MS)
  expect((await bandNow($))[2]?.text).toBe('1 critical · 16 high · 72 medium · 27 low · 3 info open · scanned 25 h ago')

  write(findings({ counts: quiet, new_kev: [{ cveID: 'CVE-2026-0001', possible_match: true }] }))
  await clock.advance(MINUTE_MS)
  expect((await bandNow($))[2]?.text).toBe(
    '16 high · 72 medium · 27 low · 3 info open · 1 new KEV entry (1 possible match) · scanned 25 h ago',
  )

  write(findings({ counts: quiet, new_kev: [] }))
  await clock.advance(MINUTE_MS)
  expect(await bandNow($)).toEqual([])

  // A check the scan could not run leaves part of the report unknown, so it shows until a scan runs it; a suppressed
  // one, a check that ran and skipped some items, and an incomplete brew vulns run, which stays while any tap is
  // untrusted, do not.
  const failed = (collector: string, status: string) => ({ fingerprint: `coverage:collector:${collector}`, severity: 'info', status })
  write(findings({ counts: quiet, new_kev: [], findings: [failed('brew.installed', 'unchanged'), failed('apps', 'new')] }))
  await clock.advance(MINUTE_MS)
  const twoFailed = await bandNow($)
  expect(twoFailed[2]?.text).toBe('2 checks failed · 16 high · 72 medium · 27 low · 3 info open · scanned 25 h ago')
  expect(twoFailed[3]).toEqual({ text: '2 checks failed · ', color: 'warning', weight: undefined, dimColor: undefined })

  write(findings({ counts: quiet, new_kev: [], findings: [failed('brew.installed', 'unchanged')] }))
  await clock.advance(MINUTE_MS)
  expect((await bandNow($))[2]?.text).toBe('1 check failed · 16 high · 72 medium · 27 low · 3 info open · scanned 25 h ago')

  write(findings({ counts: quiet, new_kev: [], findings: [
    failed('brew.installed', 'suppressed'),
    { fingerprint: 'coverage:partial:apps', severity: 'info', status: 'new' },
    { fingerprint: 'coverage:brew-vulns-incomplete', severity: 'info', status: 'unchanged' },
  ] }))
  await clock.advance(MINUTE_MS)
  expect(await bandNow($)).toEqual([])

  await clock.advance(HOUR_MS)
  expect((await bandNow($))[2]?.text).toBe('scanned 26 h ago · 16 high · 72 medium · 27 low · 3 info open')
})

test('an open Zero Wire match keeps the band up on every scan until it resolves, and says how many in red', async ($, on) => {
  const clock = mock.clock(on, { now: SCANNED_MS + HOUR_MS })
  const { write } = world(on)
  // zeroWireFingerprint in internal/analyze/osv.go: zero-wire:<CVE id>:<formula>.
  const match = (formula: string, status: string) => ({ fingerprint: `zero-wire:CVE-2099-0601:${formula}`, severity: 'high', status })
  const quiet = { critical: 0, high: 1, medium: 0, low: 0, info: 0, new: 0, suppressed: 0, resolved: 0 }
  write(findings({ counts: { ...quiet, new: 1 }, new_kev: [], findings: [match('node', 'new')] }))
  await start($)
  const found = await bandNow($)
  expect(found[2]?.text).toBe('1 Zero Wire match affected · 1 high open · 1 new · scanned 1 h ago')
  expect(found[3]).toEqual({ text: '1 Zero Wire match affected · ', color: 'error', weight: undefined, dimColor: undefined })

  // The next scan carries the finding unchanged, with nothing new: the band stays up for it.
  write(findings({ generated_at: '2026-11-25T12:00:00Z', counts: quiet, new_kev: [], findings: [match('node', 'unchanged')] }))
  await clock.advance(MINUTE_MS)
  expect((await bandNow($))[2]?.text).toBe('1 Zero Wire match affected · 1 high open · scanned 0 h ago')

  // Failed checks stay first; the matches follow them, ahead of the counts the end of the row may lose.
  write(findings({ generated_at: '2026-11-25T12:00:00Z', counts: { ...quiet, high: 2 }, new_kev: [], findings: [
    match('node', 'unchanged'),
    match('ruby', 'unchanged'),
    { fingerprint: 'coverage:collector:apps', severity: 'info', status: 'unchanged' },
  ] }))
  await clock.advance(MINUTE_MS)
  expect((await bandNow($))[2]?.text).toBe('1 check failed · 2 Zero Wire matches affected · 2 high open · scanned 0 h ago')

  // Dismiss hides it until the next scan, which shows it again.
  const ui = await $.ui.mount({ ...BAND, surface: 'terminal' })
  await ui.press({ key: 'dismiss' })
  await ui.unmount()
  expect(await bandNow($)).toEqual([])
  write(findings({ generated_at: '2026-11-25T12:02:00Z', counts: quiet, new_kev: [], findings: [match('node', 'unchanged')] }))
  await clock.advance(MINUTE_MS)
  expect((await bandNow($))[2]?.text).toBe('1 Zero Wire match affected · 1 high open · scanned 0 h ago')

  // A suppressed match does not keep it up.
  write(findings({ generated_at: '2026-11-25T12:03:00Z', counts: { ...quiet, high: 0, suppressed: 1 }, new_kev: [],
    findings: [match('node', 'suppressed')] }))
  await clock.advance(MINUTE_MS)
  expect(await bandNow($)).toEqual([])
})

test('a scan 26 hours old shows its age in yellow at the front of the row, and the band moves the age on each minute', async ($, on) => {
  const clock = mock.clock(on, { now: SCANNED_MS + 25 * HOUR_MS + 59 * MINUTE_MS })
  const { write } = world(on)
  write(findings({ new_kev: [] }))
  await start($)
  expect((await bandNow($)).at(-1)).toEqual({ text: ' · scanned 25 h ago', color: undefined, weight: undefined, dimColor: true })

  await clock.advance(MINUTE_MS)

  const stale = await bandNow($)
  expect(stale[2]?.text).toBe('scanned 26 h ago · 16 high · 72 medium · 27 low · 3 info open · 118 new')
  expect(stale[3]).toEqual({ text: 'scanned 26 h ago · ', color: 'warning', weight: undefined, dimColor: undefined })
})

test('Dismiss hides the band until a scan writes a new report; a stale report shows anyway, with Scan in place of Dismiss', async ($, on) => {
  const clock = mock.clock(on, { now: SCANNED_MS + HOUR_MS })
  const { state, write } = world(on)
  write(findings())
  await start($)
  let ui = await $.ui.mount({ ...BAND, surface: 'terminal' })
  await ui.press({ key: 'dismiss' })
  await ui.unmount()
  expect(await bandNow($)).toEqual([])

  await clock.advance(MINUTE_MS)
  expect(await bandNow($)).toEqual([])

  write(findings({ generated_at: '2026-11-25T12:00:00Z' }))
  await clock.advance(MINUTE_MS)
  expect((await bandNow($))[2]?.text).toBe(
    '16 high · 72 medium · 27 low · 3 info open · 118 new · 2 new KEV entries (1 possible match) · scanned 0 h ago',
  )

  ui = await $.ui.mount({ ...BAND, surface: 'terminal' })
  await ui.press({ key: 'dismiss' })
  await ui.unmount()
  await clock.set(Date.UTC(2026, 10, 26, 14))
  ui = await $.ui.mount({ ...BAND, surface: 'terminal' })
  expect((await ui.findAll({ type: 'Text' })).map(t => t.text)[2]).toBe(
    'scanned 26 h ago · 16 high · 72 medium · 27 low · 3 info open · 118 new · 2 new KEV entries (1 possible match)',
  )
  expect((await ui.findAll({ type: 'Button' })).map(b => b.props.label)).toEqual(['Brief', 'Details', 'Scan'])
  await ui.press({ key: 'scan' })
  await ui.unmount()
  expect(state.commands).toEqual([SCAN_COMMAND])
})

test('a dismissal made in another session hides the same report, and only that report', async ($, on) => {
  mock.clock(on, { now: SCANNED_MS + HOUR_MS })
  const { write } = world(on, {}, { dismissedScanMs: SCANNED_MS })
  write(findings())
  await start($)
  expect(await bandNow($)).toEqual([])
})

test('Show band in the pane brings a dismissed band back, in every session, and is offered only while the band is dismissed', async ($, on) => {
  const clock = mock.clock(on, { now: SCANNED_MS + HOUR_MS })
  const { write } = world(on, {}, { dismissedScanMs: SCANNED_MS })
  write(findings())
  await start($)
  expect(await bandNow($)).toEqual([])

  let pane = await $.ui.mount({ ...PANE, surface: 'terminal' })
  expect((await pane.findAll({ type: 'Button' })).map(b => b.props.label).slice(0, 3)).toEqual(['Brief', 'Scan', 'Show band'])
  await pane.press({ key: 'show-band' })
  await pane.unmount()
  expect((await bandNow($))[2]?.text).toBe(
    '16 high · 72 medium · 27 low · 3 info open · 118 new · 2 new KEV entries (1 possible match) · scanned 1 h ago',
  )

  // The next poll reads the store again, as another session's does: the band stays only if the dismissal is gone.
  await clock.advance(MINUTE_MS)
  expect((await bandNow($)).length).toBeGreaterThan(0)
  pane = await $.ui.mount({ ...PANE, surface: 'terminal' })
  expect((await pane.findAll({ type: 'Button' })).map(b => b.props.label)).not.toContain('Show band')
  await pane.unmount()
})

test('a dismissal of an earlier report leaves a new one showing', async ($, on) => {
  mock.clock(on, { now: SCANNED_MS + HOUR_MS })
  const { write } = world(on, {}, { dismissedScanMs: SCANNED_MS - 24 * HOUR_MS })
  write(findings())
  await start($)
  expect((await bandNow($))[2]?.text).toBe(
    '16 high · 72 medium · 27 low · 3 info open · 118 new · 2 new KEV entries (1 possible match) · scanned 1 h ago',
  )
})

test('a new scan written while the session runs shows on the next poll', async ($, on) => {
  const clock = mock.clock(on, { now: SCANNED_MS })
  const { write } = world(on)
  await start($)
  expect((await bandNow($)).map(t => t.text)).toEqual(['◉ bloodhounds', '│', 'no scan yet'])

  write(findings({ new_kev: [] }))
  await clock.advance(MINUTE_MS)

  expect((await bandNow($)).slice(0, 3).map(t => t.text)).toEqual([
    '◉ bloodhounds',
    '│',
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
    '◉ bloodhounds',
    '│',
    'cannot read findings.json: it is schema 1, and this version reads only schema 3. Delete it and scan again',
  ])
})

test('a findings.json read that failed is tried again on the next poll, with no new scan', async ($, on) => {
  const clock = mock.clock(on, { now: SCANNED_MS })
  const { state, write } = world(on)
  write(findings())
  state.readFails = 1
  await start($)
  expect((await bandNow($))[2]?.text).toBe('cannot read findings.json: no implementation for fs.read')
  const ui = await $.ui.mount({ ...PANE, surface: 'terminal' })
  expect((await ui.findAll({ type: 'Text' })).map(t => t.text)).toEqual(['cannot read findings.json: no implementation for fs.read', '[ Scan ]'])
  await ui.unmount()

  await clock.advance(MINUTE_MS)

  expect((await bandNow($))[2]?.text).toBe('16 high · 72 medium · 27 low · 3 info open · 118 new · 2 new KEV entries (1 possible match) · scanned 0 h ago')
})

test('findings.json that is not JSON, or misses a count, says what is wrong', async ($, on) => {
  const clock = mock.clock(on, { now: SCANNED_MS })
  const { write } = world(on)
  write('{"schema": 3, "coun')
  await start($)
  expect((await bandNow($))[2]?.text).toMatch(/^cannot read findings\.json: JSON Parse error/)

  const counts = { critical: 0, high: 1, medium: 0, low: 0, info: 0, suppressed: 0, resolved: 0 }
  write(findings({ counts }))
  await clock.advance(MINUTE_MS)
  expect((await bandNow($))[2]?.text).toBe('cannot read findings.json: counts.new is undefined, not a count')

  for (const [list, said] of [
    [undefined, 'findings is undefined, not a list'],
    [[3], 'findings[0] is 3, not an object'],
    [[{ fingerprint: null, status: 'new' }], 'findings[0].fingerprint is null, not text'],
    [[{ fingerprint: 'coverage:collector:apps' }], 'findings[0].status is undefined, not text'],
    [[{ fingerprint: 'zero-wire:CVE-2099-0601:node', status: 7 }], 'findings[0].status is 7, not text'],
  ] as const) {
    write(findings({ findings: list }))
    await clock.advance(MINUTE_MS)
    expect((await bandNow($))[2]?.text).toBe(`cannot read findings.json: ${said}`)
  }
})

test('BLOODHOUNDS_DATA_DIR wins over the plugin data folder, as it does for the CLI', async ($, on) => {
  mock.clock(on, { now: SCANNED_MS })
  const { write } = world(on, { BLOODHOUNDS_DATA_DIR: '/elsewhere' })
  write(findings())
  await start($)

  expect((await bandNow($)).map(t => t.text)).toEqual(['◉ bloodhounds', '│', 'no scan yet'])
})

test('buttons are drawn in Claude Code blue, brackets and all, on the terminal', async ($, on) => {
  mock.clock(on, { now: SCANNED_MS })
  const { write } = world(on)
  write(findings())
  await start($)

  const band = await $.ui.mount({ ...BAND, surface: 'terminal' })
  const faces = (await band.findAll({ type: 'Text' })).filter(t => BUTTON_FACE.test(t.text))
  await band.unmount()
  expect(faces.map(t => [t.text, t.props.color])).toEqual([
    ['[ Brief ]', 'suggestion'],
    ['[ Details ]', 'suggestion'],
    ['[ Dismiss ]', 'suggestion'],
  ])
  const pane = await $.ui.mount({ ...PANE, surface: 'terminal' })
  const paneFaces = (await pane.findAll({ type: 'Text' })).filter(t => BUTTON_FACE.test(t.text))
  await pane.unmount()
  expect(paneFaces.map(t => [t.text, t.props.color])).toEqual(
    ['Brief', 'Scan', 'Open Settings', 'Suppress', 'Open Settings', 'Suppress', 'Open Settings', 'Suppress', 'Upgrade', 'Suppress', 'Suppress']
      .map(label => [`[ ${label} ]`, 'suggestion']),
  )

  // Another surface draws its own buttons, with no bracketed text.
  for (const site of [BAND, PANE]) {
    const desktop = await $.ui.mount({ ...site, surface: 'desktop' })
    expect((await desktop.findAll({ type: 'Text' })).filter(t => BUTTON_FACE.test(t.text))).toEqual([])
    await desktop.unmount()
  }
})

test('the band yields to a survey', async ($, on) => {
  mock.clock(on, { now: SCANNED_MS })
  const { write } = world(on)
  write(findings())
  await start($)

  expect(await bandNow($, 'terminal', { hasSurvey: true })).toEqual([])
})


type Drawn = { texts: Seen[]; links: [unknown, unknown][]; buttons: unknown[] }

// The pane as drawn now: its texts with the props that colour them, its links and its buttons, top to bottom.
async function paneNow($: Parameters<TestBody>[0], surface: 'terminal' | 'desktop' = 'terminal'): Promise<Drawn> {
  const ui = await $.ui.mount({ ...PANE, surface })
  const texts = await ui.findAll({ type: 'Text' })
  const links = await ui.findAll({ type: 'Link' })
  const buttons = await ui.findAll({ type: 'Button' })
  await ui.unmount()
  return {
    texts: texts.filter(t => !BUTTON_FACE.test(t.text)).map(t => ({
      text: t.text,
      color: t.props.color,
      weight: t.props.weight,
      dimColor: t.props.dimColor,
      backgroundColor: t.props.backgroundColor,
    })),
    links: links.map(l => [l.props.label, l.props.href]),
    buttons: buttons.map(b => b.props.label),
  }
}

function seen(drawn: Drawn, text: string): Seen | undefined {
  return drawn.texts.find(t => t.text === text)
}

// The texts from the Not checked heading to the Sources heading, rules left out.
function coverageSections(drawn: Drawn): string[] {
  const texts = drawn.texts.map(t => t.text).filter(text => !/^─*$/.test(text))
  return texts.slice(texts.indexOf('Not checked'), texts.indexOf('Sources'))
}

test('the pane shows the brief: severities in colour, fixes under findings, formulae and ids linked to their sources', async ($, on) => {
  mock.clock(on, { now: SCANNED_MS + HOUR_MS })
  const { write } = world(on)
  write(findings())
  await start($)

  for (const surface of ['terminal', 'desktop'] as const) {
    const drawn = await paneNow($, surface)
    expect([' 3 HIGH ', ' 3 MEDIUM ', ' 2 LOW ', ' 2 INFO '].map(text => seen(drawn, text))).toEqual([
      { text: ' 3 HIGH ', color: 'inverseText', weight: 'bold', dimColor: undefined, backgroundColor: 'error' },
      { text: ' 3 MEDIUM ', color: 'inverseText', weight: 'bold', dimColor: undefined, backgroundColor: 'warning' },
      { text: ' 2 LOW ', color: 'inverseText', weight: 'bold', dimColor: undefined, backgroundColor: 'inactive' },
      { text: ' 2 INFO ', color: 'inverseText', weight: 'bold', dimColor: undefined, backgroundColor: 'inactive' },
    ])
    expect(seen(drawn, 'scanned 1 h ago · 10 new · 0 resolved')?.text).toBeDefined()
    expect(seen(drawn, 'KEV fresh · EPSS fresh · Zero Wire fresh')?.dimColor).toBe(true)
    expect(seen(drawn, 'Fix first')).toEqual({ text: 'Fix first', color: 'error', weight: 'bold', dimColor: undefined })
    expect(seen(drawn, ' HIGH ')?.backgroundColor).toBe('error')
    expect(seen(drawn, 'Remote Login (ssh) is on')?.weight).toBe('bold')
    expect(seen(drawn, ' NEW ')).toEqual({ text: ' NEW ', color: 'inverseText', weight: 'bold', dimColor: undefined, backgroundColor: 'claude' })
    expect(seen(drawn, 'macOS 27.0.1 is available')?.text).toBeDefined()
    expect(seen(drawn, 'Turn it off in System Settings > General > Sharing if you do not use it.')?.dimColor).toBe(true)
    expect(seen(drawn, 'upgrade to 1.0.3: 1 fixed by the upgrade, 1 fix unverified')?.text).toBeDefined()
    expect(seen(drawn, 'upgrade to 1.0.3')?.color).toBe('success')
    expect(seen(drawn, '4.00%')?.text).toBeDefined()
    expect(seen(drawn, 'EPSS is the highest score of any one CVE: its chance of exploitation in the next 30 days.')?.dimColor).toBe(true)
    expect(seen(drawn, ' IN KEV ')).toEqual({ text: ' IN KEV ', color: 'inverseText', weight: 'bold', dimColor: undefined, backgroundColor: 'error' })
    expect(seen(drawn, 'Homebrew has no newer version of otherlib yet. Remove it if you do not need it.')?.dimColor).toBe(true)
    expect(seen(drawn, 'is in examplelib and otherlib: one vulnerability, listed once per formula.')?.text).toBeDefined()
    expect(
      seen(drawn, '1 entry since the last scan; 1 possible match. Brief checks each against the installed version.')?.text,
    ).toBeDefined()
    expect(seen(drawn, 'Examplesoft examplelib, matched on formula:examplelib')?.text).toBeDefined()
    expect(seen(drawn, 'Zero Wire')).toEqual({ text: 'Zero Wire', color: 'error', weight: 'bold', dimColor: undefined })
    expect(seen(drawn, 'in examplelib · reviewed 2026-11-19')?.dimColor).toBe(true)
    expect(seen(drawn, 'possible match: app:Widget Viewer · reviewed 2026-11-18')?.dimColor).toBe(true)
    expect(seen(drawn, 'reviewed 2026-11-17')?.dimColor).toBe(true)
    expect(seen(drawn, 'could not verify brotli: OSV has no Bitnami record of this formula for the CVE')?.dimColor).toBe(true)
    expect(seen(drawn, 'affected: node 26.12.0 is below 26.12.1, from a record cached 30.0 h before the scan')).toEqual({
      text: 'affected: node 26.12.0 is below 26.12.1, from a record cached 30.0 h before the scan', color: 'error',
      weight: undefined, dimColor: undefined })
    expect(
      seen(drawn, "fixed here per OSV's Bitnami record: node 26.12.0 is at or past 26.11.0, from a record cached 21.0 h before the scan")
        ?.dimColor,
    ).toBe(true)
    expect(seen(drawn, 'Full report: ~/data/report.md')?.text).toBeDefined()
    expect(coverageSections(drawn)).toEqual([
      'Not checked', 'brew vulns did not check every formula.', 'Run brew vulns again.',
      'Checked with gaps', 'Checked apps but skipped some items.', 'Check those items yourself.',
    ])
    expect(seen(drawn, 'Checked with gaps')).toEqual({ text: 'Checked with gaps', color: 'error', weight: 'bold', dimColor: undefined })
    expect(drawn.links).toEqual([
      ['Apple security releases', APPLE],
      ['examplelib', 'https://formulae.brew.sh/formula/examplelib'],
      ['CVE-2099-0504', NVD + 'CVE-2099-0504'],
      ['Examplelib flaw', ZERO_WIRE + 'examplelib-flaw'],
      ['otherlib', 'https://formulae.brew.sh/formula/otherlib'],
      ['CVE-2099-0502', NVD + 'CVE-2099-0502'],
      ['CVE-2099-0502', NVD + 'CVE-2099-0502'],
      ['CVE-2099-0501', 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=CVE-2099-0501'],
      ['Examplelib flaw', ZERO_WIRE + 'examplelib-flaw'],
      ['CVE-2099-0504', NVD + 'CVE-2099-0504'],
      ['Widget flaw', ZERO_WIRE + 'widget-flaw'],
      ['node2shell', ZERO_WIRE + 'node2shell'],
      ['CVE-2099-0601', NVD + 'CVE-2099-0601'],
      ['CVE-2099-0601', NVD + 'CVE-2099-0601'],
      ['CVE-2099-0602', NVD + 'CVE-2099-0602'],
      ['CISA KEV catalog', 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog'],
      ['FIRST EPSS', 'https://www.first.org/epss/'],
      ['OSV', 'https://osv.dev'],
      ['Apple security releases', APPLE],
      ['Cloudflare Radar Zero Wire', 'https://radar.cloudflare.com/zero-wire'],
    ])
    expect(drawn.buttons).toEqual(['Brief', 'Scan', 'Open Settings', 'Suppress', 'Open Settings', 'Suppress', 'Open Settings', 'Suppress', 'Upgrade', 'Suppress', 'Suppress'])
  }
})

test("the pane runs the plugin's brief --json on the data folder once per scan, and moves the age on each minute", async ($, on) => {
  const clock = mock.clock(on, { now: SCANNED_MS + 25 * HOUR_MS + 59 * MINUTE_MS })
  const { state, write } = world(on)
  write(findings())
  await start($)
  await clock.advance(MINUTE_MS)

  expect(state.runs).toEqual([
    { argv: [`${ROOT}/bin/bloodhounds`, 'brief', '--json'], env: { BLOODHOUNDS_DATA_DIR: DATA } },
  ])
  expect(state.dataDirRuns).toEqual([
    { argv: [`${ROOT}/bin/bloodhounds`, 'data-dir'], env: { BLOODHOUNDS_DATA_DIR: DATA }, timeoutMs: 10_000 },
  ])
  expect(seen(await paneNow($), 'scanned 26 h ago (stale: scan again)')).toEqual({
    text: 'scanned 26 h ago (stale: scan again)', color: 'warning', weight: undefined, dimColor: false,
  })

  write(findings())
  await clock.advance(MINUTE_MS)
  expect(state.runs.length).toBe(2)
})

test('a failing brief --json shows its error in the pane, and the band still shows the counts', async ($, on) => {
  mock.clock(on, { now: SCANNED_MS })
  const { state, write } = world(on)
  state.brief = { exitCode: 1, stdout: '', stderr: 'bloodhounds: findings.json is not a schema 3 file\n' }
  write(findings())
  await start($)

  const ui = await $.ui.mount({ ...PANE, surface: 'terminal' })
  expect((await ui.findAll({ type: 'Text' })).map(t => t.text)).toEqual([
    'bloodhounds brief --json failed: bloodhounds: findings.json is not a schema 3 file',
    '[ Scan ]',
  ])
  await ui.unmount()
  expect((await bandNow($))[2]?.text).toBe('16 high · 72 medium · 27 low · 3 info open · 118 new · 2 new KEV entries (1 possible match) · scanned 0 h ago')
})

test('a brief read that failed is tried again on the next poll, with no new scan', async ($, on) => {
  const clock = mock.clock(on, { now: SCANNED_MS })
  const { state, write } = world(on)
  const good = state.brief
  state.brief = { exitCode: 1, stdout: '', stderr: 'bloodhounds: the data folder is busy\n' }
  write(findings())
  await start($)
  expect((await paneNow($)).texts.map(t => t.text)).toEqual(['bloodhounds brief --json failed: bloodhounds: the data folder is busy'])

  state.brief = good
  await clock.advance(MINUTE_MS)

  expect(seen(await paneNow($), 'Fix first')?.text).toBe('Fix first')
  expect(state.runs.length).toBe(2)
})

test('a brief --json that refuses the data folder runs again only once findings.json changes, and neither the pane nor the stale band offers Scan', async ($, on) => {
  const clock = mock.clock(on, { now: SCANNED_MS })
  const { state, write } = world(on)
  state.brief = { exitCode: 2, stdout: '', stderr: 'bloodhounds: the data folder /data/claude-bloodhounds belongs to uid 502, not to you (uid 501).\n' }
  write(findings())
  await start($)
  const ui = await $.ui.mount({ ...PANE, surface: 'terminal' })
  expect((await ui.findAll({ type: 'Text' })).map(t => t.text)).toEqual([
    'bloodhounds brief --json failed: bloodhounds: the data folder /data/claude-bloodhounds belongs to uid 502, not to you (uid 501).',
  ])
  await ui.unmount()

  await clock.advance(MINUTE_MS)
  expect(state.runs.length).toBe(1)

  write(findings())
  await clock.advance(MINUTE_MS)
  expect(state.runs.length).toBe(2)

  await clock.set(SCANNED_MS + 26 * HOUR_MS)
  const band = await $.ui.mount({ ...BAND, surface: 'terminal' })
  expect((await band.findAll({ type: 'Text' })).map(t => t.text)[2]).toMatch(/^scanned 26 h ago · /)
  expect((await band.findAll({ type: 'Button' })).map(b => b.props.label)).toEqual(['Brief', 'Details'])
  await band.unmount()
})

test('brief output of another version, or with a link that is not https, is refused naming what is wrong', async ($, on) => {
  const clock = mock.clock(on, { now: SCANNED_MS })
  const { state, write } = world(on)
  state.brief = { ...state.brief, stdout: JSON.stringify({ ...BRIEF, version: 1 }) }
  write(findings())
  await start($)
  expect((await paneNow($)).texts.map(t => t.text)).toEqual([
    'bloodhounds brief --json failed: it is version 1, and this pane reads only version 2',
  ])

  const sources = [{ label: 'OSV', url: 'javascript:alert(1)' }]
  state.brief = { ...state.brief, stdout: JSON.stringify({ ...BRIEF, sources }) }
  write(findings())
  await clock.advance(MINUTE_MS)
  expect((await paneNow($)).texts.map(t => t.text)).toEqual([
    'bloodhounds brief --json failed: sources[0].url is "javascript:alert(1)", not an https link',
  ])

  const briefings = [{ ...BRIEF.zero_wire.briefings[1], url: 'http://radar.cloudflare.com/zero-wire/widget-flaw' }]
  state.brief = { ...state.brief, stdout: JSON.stringify({ ...BRIEF, zero_wire: { status: 'fresh', briefings } }) }
  write(findings())
  await clock.advance(MINUTE_MS)
  expect((await paneNow($)).texts.map(t => t.text)).toEqual([
    'bloodhounds brief --json failed: zero_wire.briefings[0].url is "http://radar.cloudflare.com/zero-wire/widget-flaw", not an https link',
  ])

  for (const [change, error] of [
    [{ verdict: 'safe' }, 'zero_wire.briefings[0].checks[1].verdict is "safe", not a verdict'],
    [{ reason_label: 'busy' }, 'zero_wire.briefings[0].checks[1].reason_label is "busy" for the verdict affected'],
    [{ record_age_hours: 'old' }, 'zero_wire.briefings[0].checks[1].record_age_hours is "old", not an age in hours'],
  ] as const) {
    const checks = [NODE2SHELL.checks[0], { ...NODE2SHELL.checks[1], ...change }]
    state.brief = { ...state.brief, stdout: JSON.stringify({ ...BRIEF, zero_wire: { status: 'fresh', briefings: [{ ...NODE2SHELL, checks }] } }) }
    write(findings())
    await clock.advance(MINUTE_MS)
    expect((await paneNow($)).texts.map(t => t.text)).toEqual([`bloodhounds brief --json failed: ${error}`])
  }
})

test('a brief whose partial is missing, not a list, or holds a bad entry is refused', async ($, on) => {
  const clock = mock.clock(on, { now: SCANNED_MS })
  const { state, write } = world(on)
  const { partial: _, ...missing } = BRIEF
  state.brief = { ...state.brief, stdout: JSON.stringify(missing) }
  write(findings())
  await start($)
  expect((await paneNow($)).texts.map(t => t.text)).toEqual(['bloodhounds brief --json failed: partial is undefined, not a list'])

  state.brief = { ...state.brief, stdout: JSON.stringify({ ...BRIEF, partial: null }) }
  write(findings())
  await clock.advance(MINUTE_MS)
  expect((await paneNow($)).texts.map(t => t.text)).toEqual(['bloodhounds brief --json failed: partial is null, not a list'])

  state.brief = { ...state.brief, stdout: JSON.stringify({ ...BRIEF, partial: [{ title: 7, fix: 'x' }] }) }
  write(findings())
  await clock.advance(MINUTE_MS)
  expect((await paneNow($)).texts.map(t => t.text)).toEqual(['bloodhounds brief --json failed: partial[0].title is 7, not text'])
})

test('Suppress on a finding or a formula hands it to the suppress skill; a fingerprint outside the safe characters gets no button', async ($, on) => {
  mock.clock(on, { now: SCANNED_MS })
  const { state, write } = world(on)
  const actions = [
    BRIEF.actions[0],
    { ...BRIEF.actions[1], fingerprint: `os-update:${'9'.repeat(111)}` },
    { ...BRIEF.actions[2], fingerprint: "posture:firewall:off'; rm -rf ~" },
  ]
  const homebrew = [{ ...BRIEF.homebrew[0], formula: 'examplelib;id' }, BRIEF.homebrew[1]]
  state.brief = { ...state.brief, stdout: JSON.stringify({ ...BRIEF, actions, homebrew }) }
  write(findings())
  await start($)

  const ui = await $.ui.mount({ ...PANE, surface: 'terminal' })
  expect((await ui.findAll({ type: 'Button' })).map(b => b.props.label)).toEqual(['Brief', 'Scan', 'Open Settings', 'Suppress', 'Open Settings', 'Suppress'])
  await ui.press({ key: 'suppress:sharing:remote_login' })
  await ui.press({ key: 'suppress:formula otherlib' })
  await ui.unmount()

  expect(state.commands).toEqual([`${SUPPRESS_COMMAND} sharing:remote_login`, `${SUPPRESS_COMMAND} formula otherlib`])
})

test('Open Settings opens the System Settings pane a fix names; Upgrade hands a formula Homebrew can upgrade to the upgrade skill', async ($, on) => {
  mock.clock(on, { now: SCANNED_MS })
  const { state, write } = world(on)
  const listener = { ...BRIEF.actions[2], fingerprint: 'listener:any:63927:ExampleServer', title: 'ExampleServer accepts connections' }
  const actions = [...BRIEF.actions, listener]
  state.brief = { ...state.brief, stdout: JSON.stringify({ ...BRIEF, actions }) }
  write(findings())
  await start($)

  const ui = await $.ui.mount({ ...PANE, surface: 'terminal' })
  expect((await ui.findAll({ type: 'Button' })).map(b => b.props.label)).toEqual([
    'Brief', 'Scan',
    'Open Settings', 'Suppress',
    'Open Settings', 'Suppress',
    'Open Settings', 'Suppress',
    'Suppress',
    'Upgrade', 'Suppress',
    'Suppress',
  ])
  expect((await ui.findAll({ type: 'Text' })).map(t => t.text)).toContain(
    'If your organisation manages this Mac, ask its IT team before you turn this off.',
  )
  const before = state.runs.length
  await ui.press({ key: 'settings:sharing:remote_login' })
  await ui.press({ key: 'settings:os-update:macOS 27.0.1' })
  await ui.press({ key: 'settings:posture:firewall:off' })
  await ui.press({ key: 'upgrade:examplelib' })
  await ui.unmount()

  expect(state.runs.slice(before).map(run => run.argv)).toEqual([
    ['/usr/bin/open', 'x-apple.systempreferences:com.apple.Sharing-Settings.extension?Services_RemoteLogin'],
    ['/usr/bin/open', 'x-apple.systempreferences:com.apple.Software-Update-Settings.extension'],
    ['/usr/bin/open', 'x-apple.systempreferences:com.apple.Network-Settings.extension?Firewall'],
  ])
  expect(state.commands).toEqual([`${UPGRADE_COMMAND} examplelib`])

  state.openFails = true
  const again = await $.ui.mount({ ...PANE, surface: 'terminal' })
  await again.press({ key: 'settings:sharing:remote_login' })
  await again.unmount()
  expect(state.toasts).toEqual(['System Settings did not open: no implementation for process.run'])
})

test('with no data folder the band and the pane say so, and the pane offers no Scan', async ($, on) => {
  mock.clock(on, { now: SCANNED_MS })
  const { state } = world(on)
  state.hookEnv = { CLAUDE_PLUGIN_ROOT: ROOT }
  await start($)

  expect((await bandNow($))[2]?.text).toBe('no data folder: Claude Code gave no CLAUDE_PLUGIN_DATA')
  const ui = await $.ui.mount({ ...PANE, surface: 'terminal' })
  expect((await ui.findAll({ type: 'Text' })).map(t => t.text)).toEqual(['no data folder: Claude Code gave no CLAUDE_PLUGIN_DATA'])
  await ui.unmount()
})

test('with no scan the pane offers Scan, which runs the scan skill', async ($, on) => {
  mock.clock(on, { now: SCANNED_MS })
  const { state } = world(on)
  await start($)

  const ui = await $.ui.mount({ ...PANE, surface: 'terminal' })
  expect((await ui.findAll({ type: 'Text' })).map(t => t.text)).toEqual([
    'No scan yet. A scan takes about a minute and changes nothing on this Mac.',
    '[ Scan ]',
  ])
  await ui.press({ key: 'pane-scan' })
  await ui.unmount()

  expect(state.commands).toEqual([SCAN_COMMAND])
  expect(state.runs).toEqual([])
})

test('nothing opens the pane at session start; /bloodhounds and Details open it and say why when it is not drawn', async ($, on) => {
  mock.clock(on, { now: SCANNED_MS })
  const { state, write } = world(on)
  write(findings())
  await start($)
  expect(state.opened).toEqual([])

  expect(await $.command.run(TYPED)).toEqual({ text: 'bloodhounds pane opened.' })

  state.placed = { isPlaced: false, reason: 'the terminal is 80 columns wide' }
  expect(await $.command.run(TYPED)).toEqual({ text: 'bloodhounds pane: the terminal is 80 columns wide' })
  const band = await $.ui.mount({ ...BAND, surface: 'terminal' })
  await band.press({ key: 'details' })
  await band.unmount()

  expect(state.opened).toEqual([0, 1, 2].map(() => ({ id: PANE_ID, title: 'bloodhounds' })))
  expect(state.toasts).toEqual(['bloodhounds pane: the terminal is 80 columns wide'])
})

// The band's and the pane's text once the session has started with the binary as `set` leaves it.
async function saysAtStart($: Parameters<TestBody>[0], on: Parameters<TestBody>[1], set: (state: ReturnType<typeof world>['state']) => void) {
  const clock = mock.clock(on, { now: SCANNED_MS })
  const { state, write } = world(on)
  state.clock = clock
  set(state)
  write(findings())
  await start($)
  await clock.advance(MINUTE_MS)
  const band = (await bandNow($)).map(t => t.text)
  const ui = await $.ui.mount({ ...PANE, surface: 'terminal' })
  const pane = (await ui.findAll({ type: 'Text' })).map(t => t.text)
  await ui.unmount()
  return { band, pane, state }
}

test('with bin/bloodhounds missing the band and the pane say the guard and the session note are off, and nothing runs', async ($, on) => {
  const { band, pane, state } = await saysAtStart($, on, state => { state.isBinaryMissing = true })
  const said = 'the guard and the session note are off: bin/bloodhounds is missing'
  expect(band).toEqual(['◉ bloodhounds', '│', said])
  expect(pane).toEqual([said])
  expect(state.dataDirRuns).toEqual([])
  expect(state.runs).toEqual([])
})

test('a bin/bloodhounds whose run rejects does not start, and the band names the error', async ($, on) => {
  const { band, pane, state } = await saysAtStart($, on, state => { state.dataDir = 'cannot start' })
  const said = 'the guard and the session note are off: bin/bloodhounds does not start (no implementation for process.run)'
  expect(band).toEqual(['◉ bloodhounds', '│', said])
  expect(pane).toEqual([said])
  expect(state.runs).toEqual([])
})

test('a bin/bloodhounds that ends in silence, as one macOS kills reads, does not start', async ($, on) => {
  const { band } = await saysAtStart($, on, state => { state.dataDir = { exitCode: 1, stdout: '', stderr: '' } })
  expect(band[2]).toBe('the guard and the session note are off: bin/bloodhounds does not start (it exited 1 with no output)')
})

test('a bin/bloodhounds that ends with a code bloodhounds never exits with does not start, and the band shows what it said', async ($, on) => {
  const { band } = await saysAtStart($, on, state => { state.dataDir = { exitCode: 3, stdout: '', stderr: 'dyld: missing symbol\n' } })
  expect(band[2]).toBe('the guard and the session note are off: bin/bloodhounds does not start (it exited 3 and said: dyld: missing symbol)')
})

test('a bin/bloodhounds that prints nothing with exit 0 does not start', async ($, on) => {
  const { band } = await saysAtStart($, on, state => { state.dataDir = { exitCode: 0, stdout: '', stderr: '' } })
  expect(band[2]).toBe('the guard and the session note are off: bin/bloodhounds does not start (it exited 0 with no output)')
})

test('a bin/bloodhounds that refuses the data folder with exit 1 and a line starts, so the band goes on to the report', async ($, on) => {
  const { band, state } = await saysAtStart($, on, state => {
    state.dataDir = { exitCode: 1, stdout: '', stderr: 'bloodhounds: the data folder is not private\n' }
  })
  expect(band[2]).toBe('16 high · 72 medium · 27 low · 3 info open · 118 new · 2 new KEV entries (1 possible match) · scanned 0 h ago')
  expect(state.runs.length).toBeGreaterThan(0)
})

test('a bin/bloodhounds that refuses the data folder with exit 2 and a line starts, so the band goes on to the report', async ($, on) => {
  const { band, state } = await saysAtStart($, on, state => {
    state.dataDir = { exitCode: 2, stdout: '', stderr: 'bloodhounds: the data folder is not private\n' }
  })
  expect(band[2]).toBe('16 high · 72 medium · 27 low · 3 info open · 118 new · 2 new KEV entries (1 possible match) · scanned 0 h ago')
  expect(state.runs.length).toBeGreaterThan(0)
})

test('a data-dir run that rejects after more than half the wait timed out, which proves nothing, so the band goes on', async ($, on) => {
  const { band } = await saysAtStart($, on, state => { state.dataDir = { rejectsAfterMs: 6_000 } })
  expect(band[2]).toBe('16 high · 72 medium · 27 low · 3 info open · 118 new · 2 new KEV entries (1 possible match) · scanned 0 h ago')
})

test('a data-dir run that rejects before half the wait does not start', async ($, on) => {
  const { band } = await saysAtStart($, on, state => { state.dataDir = { rejectsAfterMs: 4_000 } })
  expect(band[2]).toBe('the guard and the session note are off: bin/bloodhounds does not start (no implementation for process.run)')
})

test('a bin/bloodhounds killed after dyld wrote its line, read as exit 1, does not start', async ($, on) => {
  const { band } = await saysAtStart($, on, state => {
    state.dataDir = { exitCode: 1, stdout: '', stderr: 'dyld[4242]: Symbol not found: _example\n' }
  })
  expect(band[2]).toBe('the guard and the session note are off: bin/bloodhounds does not start (it exited 1 and said: dyld[4242]: Symbol not found: _example)')
})

test('a bin/bloodhounds that prints its usage text with exit 2 starts', async ($, on) => {
  const { band } = await saysAtStart($, on, state => {
    state.dataDir = { exitCode: 2, stdout: '', stderr: 'usage: bloodhounds scan [--data-dir DIR]\n' }
  })
  expect(band[2]).toBe('16 high · 72 medium · 27 low · 3 info open · 118 new · 2 new KEV entries (1 possible match) · scanned 0 h ago')
})

test('a check for bin/bloodhounds that is refused says the guard and the session note may be off', async ($, on) => {
  const { band, state } = await saysAtStart($, on, state => { state.isExistsRefused = true })
  expect(band[2]).toBe(
    'the guard and the session note are off if bin/bloodhounds is missing; it could not be checked (no implementation for fs.exists)',
  )
  expect(state.dataDirRuns).toEqual([])
})
