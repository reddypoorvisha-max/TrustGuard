const test = require('node:test')
const assert = require('node:assert/strict')
const fs = require('node:fs')
const path = require('node:path')
const vm = require('node:vm')

function createElement() {
  return {
    children: [],
    classList: { add() {} },
    className: '',
    dataset: {},
    hidden: false,
    listeners: {},
    replaceChildren(...children) { this.children = children },
    appendChild(child) { this.children.push(child); return child },
    addEventListener(type, listener) { this.listeners[type] = listener },
    textContent: '',
  }
}

test('popup warning renderer displays source, reason, action, category, and blocking status', async () => {
  const extensionDir = __dirname
  const elements = new Map()
  const storedValues = {
    'trustguard-last-assessment': {
      domain: 'current-test.invalid',
      explanation: 'The current background assessment is separate.',
      at: Date.parse('2026-12-10T14:24:00Z'),
    },
  }
  const staticNodes = [
    { dataset: { i18n: 'tagline' }, textContent: '' },
    { dataset: { i18n: 'currentWebsite' }, textContent: '' },
  ]
  const getElement = (id) => {
    if (!elements.has(id)) elements.set(id, createElement())
    return elements.get(id)
  }
  const chrome = {
    tabs: {
      async query() { return [{ url: 'https://legit-test-20261210.invalid/' }] },
      async create() {},
    },
    storage: {
      local: {
        async get(keys) {
          const names = Array.isArray(keys) ? keys : [keys]
          return Object.fromEntries(names.filter((key) => key in storedValues).map((key) => [key, storedValues[key]]))
        },
        async set(values) { Object.assign(storedValues, values) },
      },
    },
  }
  const warningEvent = {
    id: 1,
    domain: 'phish-test-20261210.invalid',
    event_type: 'warning',
    assessment_decision: 'UNCERTAIN',
    threat_category: 'PHISHING',
    evidence_source: 'OpenPhish Community Feed',
    evidence_status: 'source_url_host_match',
    explanation: 'A phishing URL on this host appears in the community feed.',
    recommended_action: 'Use caution and verify the site independently.',
    blocking_action: 'none',
    feed_verification_status: 'fresh',
    created_at: '2026-12-10T14:24:00.000000',
  }
  const unavailableEvent = {
    ...warningEvent,
    id: 2,
    domain: 'example.com',
    assessment_decision: 'SERVICE_UNAVAILABLE',
    threat_category: 'UNKNOWN',
    evidence_source: null,
    evidence_status: 'no_sources_available',
    explanation: 'No configured threat-verification source was available at the time.',
    recommended_action: 'TrustGuard could not verify this domain.',
    blocking_action: 'none',
    feed_verification_status: 'unavailable',
    created_at: '2026-12-10T14:23:11.627290',
  }
  const responses = {
    '/api/protection/status': {
      background_monitoring_status: 'Active',
      protection_status: 'Active',
    },
    '/api/protection/events?limit=10': [warningEvent, unavailableEvent],
    '/api/protection/blocked-domains': [],
  }
  const context = vm.createContext({
    URL,
    chrome,
    clearTimeout,
    document: {
      documentElement: { lang: 'en' },
      getElementById: getElement,
      createElement,
      querySelectorAll() { return staticNodes },
    },
    fetch: async (url) => {
      const data = responses[String(url).replace('http://127.0.0.1:8001', '')]
      assert.notEqual(data, undefined, `Unexpected popup request: ${url}`)
      return { ok: true, async json() { return data } }
    },
    setTimeout,
  })
  vm.runInContext(fs.readFileSync(path.join(extensionDir, 'protection-utils.js'), 'utf8'), context, {
    filename: 'protection-utils.js',
  })
  vm.runInContext(fs.readFileSync(path.join(extensionDir, 'i18n.js'), 'utf8'), context, {
    filename: 'i18n.js',
  })
  vm.runInContext(fs.readFileSync(path.join(extensionDir, 'popup.js'), 'utf8'), context, {
    filename: 'popup.js',
  })

  for (let attempt = 0; attempt < 100 && getElement('recentWarnings').children.length === 0; attempt += 1) {
    await new Promise((resolve) => setTimeout(resolve, 10))
  }
  const displayed = getElement('recentWarnings').children[0]?.textContent || ''
  assert.match(displayed, /Risk category: PHISHING/)
  assert.match(displayed, /Detection source: OpenPhish Community Feed/)
  assert.match(displayed, /Reason: A phishing URL on this host/)
  assert.match(displayed, /Recommended action: Use caution/)
  assert.match(displayed, /Blocking status: Not blocked \(warning only\)/)
  assert.match(displayed, /Recorded: 2026-12-10 14:24:00 UTC/)

  const historical = getElement('recentWarnings').children[1]?.textContent || ''
  assert.match(historical, /Historical warning – Verification unavailable/)
  assert.match(historical, /example\.com/)
  assert.match(historical, /Recorded: 2026-12-10 14:23:11 UTC/)
  assert.match(historical, /Detection source: Not provided/)
  assert.match(getElement('lastAssessmentStatus').textContent, /Latest background assessment: current-test\.invalid/)
  assert.doesNotMatch(getElement('lastAssessmentStatus').textContent, /Historical warning/)

  const languageSelector = getElement('languageSelector')
  assert.equal(languageSelector.children.length, 4)
  languageSelector.value = 'hi'
  await languageSelector.listeners.change({ target: { value: 'hi' } })
  assert.equal(storedValues['trustguard-language'], 'hi')
  assert.equal(context.document.documentElement.lang, 'hi')
  assert.equal(languageSelector.value, 'hi')
  assert.equal(staticNodes[0].textContent, 'समझदारी से ब्राउज़ करें। सुरक्षित रहें।')
})
