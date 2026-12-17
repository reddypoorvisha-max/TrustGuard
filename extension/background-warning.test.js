const test = require('node:test')
const assert = require('node:assert/strict')
const crypto = require('node:crypto')
const fs = require('node:fs')
const path = require('node:path')
const vm = require('node:vm')
const { TextEncoder } = require('node:util')

function createWorkerHarness({ assessmentFailure = false } = {}) {
  const extensionDir = __dirname
  const calls = []
  const notifications = []
  const storage = {}
  const dynamicRuleUpdates = []
  const warnings = []
  let navigationListener
  const matchingDomain = 'phishing-test.invalid'
  const nonmatchingDomain = 'legit-test-20261210.invalid'
  const confirmedDomain = 'confirmed-malware-test.invalid'
  const responses = {
    [matchingDomain]: {
      event_id: 1,
      domain: matchingDomain,
      risk_category: 'PHISHING',
      decision: 'UNCERTAIN',
      evidence_status: 'source_url_host_match',
      detection_source: 'OpenPhish Community Feed',
      source_verification_time: '2026-12-10T14:00:00Z',
      explanation: 'A phishing URL on this host appears in the community feed; the URL path was discarded and domain-wide blocking is not permitted.',
      recommended_action: 'Use caution and verify the site independently. TrustGuard will not block this uncertain result.',
      blocking_permitted: false,
      feed_verification_status: 'fresh',
      recommended_alternatives: [],
      alternatives_message: 'No verified alternative is currently available.',
    },
    [confirmedDomain]: {
      event_id: 9,
      domain: confirmedDomain,
      risk_category: 'MALWARE',
      decision: 'CONFIRMED_MALICIOUS',
      evidence_status: 'recent_active_malware_url',
      detection_source: 'URLhaus Community API',
      source_verification_time: new Date().toISOString(),
      explanation: 'A mocked test result reports recent active malware evidence for this exact host.',
      recommended_action: 'TrustGuard will block this exact host on future navigations while the source evidence remains fresh.',
      blocking_permitted: true,
      feed_verification_status: 'fresh',
      recommended_alternatives: [],
      alternatives_message: 'No verified alternative is currently available.',
    },
    [nonmatchingDomain]: {
      event_id: null,
      domain: nonmatchingDomain,
      risk_category: 'UNKNOWN',
      decision: 'LOW_RISK',
      evidence_status: 'feed_checked_no_host_match',
      detection_source: 'OpenPhish Community Feed',
      source_verification_time: '2026-12-10T14:00:00Z',
      explanation: 'No known warning was returned by the currently available sources; this does not guarantee safety.',
      recommended_action: 'Navigation is allowed. No known warning was detected; the site is not guaranteed safe.',
      blocking_permitted: false,
      feed_verification_status: 'fresh',
      recommended_alternatives: [],
      alternatives_message: 'No verified alternative is currently available.',
    },
  }
  const blockedDomains = [{
    domain: confirmedDomain,
    threat_category: 'MALWARE',
    source: 'URLhaus Community API',
    verified_at: new Date().toISOString(),
    expires_at: new Date(Date.now() + 60_000).toISOString(),
  }]

  const chrome = {
    runtime: {
      getManifest: () => ({ version: '1.0.0' }),
      onInstalled: { addListener() {} },
      onStartup: { addListener() {} },
      onMessage: { addListener() {} },
    },
    webNavigation: {
      onCommitted: {
        addListener(listener) { navigationListener = listener },
      },
    },
    alarms: { create() {}, onAlarm: { addListener() {} } },
    storage: {
      local: {
        async get(keys) {
          const names = Array.isArray(keys) ? keys : [keys]
          return Object.fromEntries(names.filter((key) => key in storage).map((key) => [key, storage[key]]))
        },
        async set(values) { Object.assign(storage, values) },
      },
    },
    declarativeNetRequest: {
      async getDynamicRules() { return [] },
      async updateDynamicRules(update) { dynamicRuleUpdates.push(update) },
    },
    notifications: {
      async create(id, options) {
        notifications.push({ id, ...options })
        return id
      },
      onButtonClicked: { addListener() {} },
    },
    tabs: { async create() {} },
  }

  async function fetchMock(url, options = {}) {
    calls.push({ url: String(url), method: options.method || 'GET', body: options.body })
    if (String(url).endsWith('/api/protection/assess')) {
      if (assessmentFailure) throw new TypeError('Failed to fetch')
      const { domain } = JSON.parse(options.body)
      return {
        ok: true,
        status: 200,
        async json() { return responses[domain] },
      }
    }
    if (String(url).endsWith('/api/protection/heartbeat')) {
      return { ok: true, status: 204, async json() { return null } }
    }
    if (String(url).endsWith('/api/protection/blocked-domains')) {
      return { ok: true, status: 200, async json() { return blockedDomains } }
    }
    if (String(url).includes('/api/protection/events/') && String(url).endsWith('/rule-status')) {
      return { ok: true, status: 200, async json() { return null } }
    }
    throw new Error(`Unexpected mocked API request: ${url}`)
  }

  const context = vm.createContext({
    AbortController,
    TextEncoder,
    URL,
    chrome,
    clearTimeout,
    console: { ...console, warn(...args) { warnings.push(args) } },
    crypto: crypto.webcrypto,
    fetch: fetchMock,
    setTimeout,
  })
  context.importScripts = (...filenames) => {
    filenames.forEach((filename) => {
      const source = fs.readFileSync(path.join(extensionDir, filename), 'utf8')
      vm.runInContext(source, context, { filename })
    })
  }
  vm.runInContext(fs.readFileSync(path.join(extensionDir, 'background.js'), 'utf8'), context, {
    filename: 'background.js',
  })

  return {
    calls,
    chrome,
    dynamicRuleUpdates,
    matchingDomain,
    navigationListener,
    nonmatchingDomain,
    confirmedDomain,
    notifications,
    storage,
    warnings,
  }
}

async function waitFor(predicate) {
  for (let attempt = 0; attempt < 100; attempt += 1) {
    if (predicate()) return
    await new Promise((resolve) => setTimeout(resolve, 10))
  }
  assert.fail('Timed out waiting for the mocked extension worker.')
}

test('worker displays OpenPhish source, reason, action, and warning-only status', async () => {
  const harness = createWorkerHarness()
  assert.equal(typeof harness.navigationListener, 'function')

  harness.navigationListener({
    frameId: 0,
    url: `https://${harness.matchingDomain}/login?token=test`,
  })
  await waitFor(() => harness.notifications.length === 1)

  const warning = harness.notifications[0]
  assert.equal(warning.title, 'TrustGuard: website needs caution')
  assert.match(warning.message, /Detection source: OpenPhish Community Feed/)
  assert.match(warning.message, /Risk category: PHISHING/)
  assert.match(warning.message, /Reason: A phishing URL on this host/)
  assert.match(warning.message, /Recommended action: Use caution/)
  assert.match(warning.message, /Blocking status: Not blocked \(warning only\)/)
  assert.equal(harness.dynamicRuleUpdates.length, 0)
  const assessRequest = harness.calls.find((call) => call.url.endsWith('/api/protection/assess'))
  assert.deepEqual(JSON.parse(assessRequest.body), { domain: harness.matchingDomain })
  assert.equal(assessRequest.method, 'POST')
})

test('worker localizes warning notifications using the extension language preference', async () => {
  const harness = createWorkerHarness()
  harness.storage['trustguard-language'] = 'hi'
  harness.navigationListener({
    frameId: 0,
    url: `https://${harness.matchingDomain}/login`,
  })
  await waitFor(() => harness.notifications.length === 1)

  const warning = harness.notifications[0]
  assert.equal(warning.title, 'TrustGuard: वेबसाइट पर सावधानी आवश्यक')
  assert.match(warning.message, /जोखिम श्रेणी: PHISHING/)
  assert.match(warning.message, /पहचान स्रोत: OpenPhish Community Feed/)
  assert.match(warning.message, /सुझाई गई कार्रवाई: सावधानी बरतें/)
  assert.match(warning.message, /ब्लॉकिंग स्थिति: ब्लॉक नहीं किया गया \(केवल चेतावनी\)/)
})

test('worker does not display a phishing warning for an OpenPhish non-match', async () => {
  const harness = createWorkerHarness()
  harness.navigationListener({
    frameId: 0,
    url: `https://${harness.nonmatchingDomain}/page`,
  })
  await waitFor(() => harness.storage['trustguard-last-assessment']?.domain === harness.nonmatchingDomain)
  assert.equal(harness.notifications.length, 0)
  assert.equal(harness.dynamicRuleUpdates.length, 0)
  assert.equal(harness.storage['trustguard-last-assessment'].decision, 'LOW_RISK')
})

test('worker reports verification unavailable when the backend cannot be reached', async () => {
  const harness = createWorkerHarness({ assessmentFailure: true })
  const domain = 'phishing-test.invalid'
  harness.navigationListener({ frameId: 0, url: `https://${domain}/` })
  await waitFor(() => harness.notifications.length === 1)

  const warning = harness.notifications[0]
  assert.equal(warning.title, 'TrustGuard: verification unavailable')
  assert.match(warning.message, new RegExp(domain.replace(/\./g, '\\.')))
  assert.match(warning.message, /Reason: The backend could not verify this domain/)
  assert.match(warning.message, /Blocking status: Not blocked \(warning only\)/)
  assert.doesNotMatch(warning.message, /Low risk|safe/i)
  assert.equal(harness.storage['trustguard-last-assessment'].decision, 'SERVICE_UNAVAILABLE')
  assert.equal(harness.dynamicRuleUpdates.length, 0)
  assert(harness.warnings.some(([message]) => String(message).includes('could not assess a visited host')))
})

test('worker synchronizes exact-host rules for a mocked confirmed malware result', async () => {
  const harness = createWorkerHarness()
  harness.navigationListener({
    frameId: 0,
    url: `https://${harness.confirmedDomain}/`,
  })

  await waitFor(() => harness.dynamicRuleUpdates.length === 1 && harness.notifications.length === 1)

  const update = harness.dynamicRuleUpdates[0]
  const rules = JSON.parse(JSON.stringify(update.addRules))
  assert.equal(rules.length, 2)
  assert.deepEqual(
    rules.map((rule) => rule.condition.urlFilter).sort(),
    [`|http://${harness.confirmedDomain}^`, `|https://${harness.confirmedDomain}^`],
  )
  assert(rules.every((rule) => rule.action.type === 'block'))
  assert(rules.every((rule) => rule.condition.resourceTypes.includes('main_frame')))
  assert(harness.calls.some((call) => call.url.endsWith('/api/protection/blocked-domains')))
  assert(harness.calls.some((call) => call.url.endsWith('/api/protection/events/9/rule-status')))
  assert.match(harness.notifications[0].message, /Block rule installed for future navigations/)
})
