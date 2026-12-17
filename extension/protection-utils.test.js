const test = require('node:test')
const assert = require('node:assert/strict')
const {
  buildExactHostRules,
  domainFromNavigationUrl,
  formatEventTimestamp,
  formatWarningDetails,
  normalizeDomain,
} = require('./protection-utils.js')

test('normalizes IDNs and rejects local, IP, and non-host inputs', () => {
  assert.equal(normalizeDomain('BÜCHER.example.'), 'xn--bcher-kva.example')
  assert.equal(normalizeDomain('localhost'), null)
  assert.equal(normalizeDomain('127.0.0.1'), null)
  assert.equal(normalizeDomain('example.com/path'), null)
  assert.equal(domainFromNavigationUrl('chrome://settings/'), null)
  assert.equal(domainFromNavigationUrl('http://localhost:8001/'), null)
  assert.equal(domainFromNavigationUrl('https://BÜCHER.example/path?token=secret'), 'xn--bcher-kva.example')
})

test('creates only fresh, exact-host main-frame rules', () => {
  const now = Date.now()
  const { rules } = buildExactHostRules([
    {
      domain: 'bad.example',
      threat_category: 'MALWARE',
      expires_at: new Date(now + 60000).toISOString(),
    },
    {
      domain: 'stale.example',
      threat_category: 'MALWARE',
      expires_at: new Date(now - 1000).toISOString(),
    },
    {
      domain: 'uncertain.example',
      threat_category: 'PHISHING',
      expires_at: new Date(now + 60000).toISOString(),
    },
  ], now)

  assert.equal(rules.length, 2)
  assert.deepEqual(rules.map((rule) => rule.condition.urlFilter), [
    '|http://bad.example^',
    '|https://bad.example^',
  ])
  assert.deepEqual(rules[0].condition.resourceTypes, ['main_frame'])
})

test('deduplicates host entries and never blocks uncertain indicators', () => {
  const expiresAt = new Date(Date.now() + 60000).toISOString()
  const { rules, entries } = buildExactHostRules([
    { domain: 'bad.example', threat_category: 'MALWARE', expires_at: expiresAt },
    { domain: 'bad.example', threat_category: 'MALWARE', expires_at: expiresAt },
    { domain: 'warning.example', threat_category: 'PHISHING', expires_at: expiresAt },
  ])
  assert.equal(entries.length, 1)
  assert.equal(rules.length, 2)
})

test('formats warning details using backend source fields and keeps OpenPhish warning-only', () => {
  const details = formatWarningDetails({
    risk_category: 'PHISHING',
    detection_source: 'OpenPhish Community Feed',
    explanation: 'A phishing URL on this host appears in the community feed.',
    recommended_action: 'Use caution and verify the site independently.',
    blocking_permitted: false,
  })

  assert.match(details, /Risk category: PHISHING/)
  assert.match(details, /Detection source: OpenPhish Community Feed/)
  assert.match(details, /Reason: A phishing URL on this host/)
  assert.match(details, /Recommended action: Use caution/)
  assert.match(details, /Blocking status: Not blocked \(warning only\)/)
})

test('formats event field aliases and degrades safely when warning metadata is missing', () => {
  const eventDetails = formatWarningDetails({
    threat_category: 'PHISHING',
    evidence_source: 'OpenPhish Community Feed',
    explanation: 'Feed host match.',
    recommended_action: 'Verify the destination.',
    blocking_action: 'none',
  })
  assert.match(eventDetails, /Detection source: OpenPhish Community Feed/)

  const missingDetails = formatWarningDetails({})
  assert.match(missingDetails, /Risk category: Unknown/)
  assert.match(missingDetails, /Detection source: Not provided/)
  assert.match(missingDetails, /Reason: No explanation provided/)
  assert.match(missingDetails, /Recommended action: No recommended action provided/)
  assert.match(missingDetails, /Blocking status: Not reported/)
})

test('formats backend timestamps as UTC and handles missing or invalid values', () => {
  assert.equal(
    formatEventTimestamp('2026-12-10T14:23:11.627290'),
    'Recorded: 2026-12-10 14:23:11 UTC',
  )
  assert.equal(
    formatEventTimestamp('2026-12-10T14:23:11+05:30'),
    'Recorded: 2026-12-10 08:53:11 UTC',
  )
  assert.equal(formatEventTimestamp(null), 'Recorded time unavailable')
  assert.equal(formatEventTimestamp('not-a-date'), 'Recorded time unavailable')
})
