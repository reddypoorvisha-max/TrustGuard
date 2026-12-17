(function (root) {
  const FIRST_RULE_ID = 1000
  const MAX_DOMAINS = 2000
  const INTERNAL_SUFFIXES = ['.localhost', '.local', '.internal', '.lan', '.home']

  function normalizeDomain(rawDomain) {
    if (typeof rawDomain !== 'string') return null
    const value = rawDomain.trim().replace(/\.$/, '')
    if (!value || /[\/\\@?#:\s]/.test(value)) return null
    try {
      const hostname = new URL(`http://${value}`).hostname.toLowerCase().replace(/\.$/, '')
      if (!hostname || !hostname.includes('.') || hostname.length > 253) return null
      if (hostname.startsWith('[') || /^\d{1,3}(?:\.\d{1,3}){3}$/.test(hostname)) return null
      if (INTERNAL_SUFFIXES.some((suffix) => hostname === suffix.slice(1) || hostname.endsWith(suffix))) return null
      return hostname
    } catch {
      return null
    }
  }

  function domainFromNavigationUrl(rawUrl) {
    try {
      const parsed = new URL(rawUrl)
      if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return null
      return normalizeDomain(parsed.hostname)
    } catch {
      return null
    }
  }

  function formatWarningDetails(value) {
    const warning = value && typeof value === 'object' ? value : {}
    const text = (candidate, fallback) => (
      typeof candidate === 'string' && candidate.trim() ? candidate.trim() : fallback
    )
    const blockingAction = warning.blocking_action
    let blockingStatus = 'Not reported'
    if (blockingAction === 'none' || warning.blocking_permitted === false) {
      blockingStatus = 'Not blocked (warning only)'
    } else if (blockingAction === 'rule_installed' || warning.rule_sync_succeeded === true) {
      blockingStatus = 'Block rule installed for future navigations'
    } else if (blockingAction === 'sync_failed' || warning.rule_sync_succeeded === false) {
      blockingStatus = 'Block rule could not be synchronized'
    } else if (blockingAction === 'eligible' || warning.blocking_permitted === true) {
      blockingStatus = 'Block rule eligible; installation not confirmed'
    }

    return [
      `Risk category: ${text(warning.risk_category || warning.threat_category, 'Unknown')}`,
      `Detection source: ${text(warning.detection_source || warning.evidence_source, 'Not provided')}`,
      `Reason: ${text(warning.explanation, 'No explanation provided')}`,
      `Recommended action: ${text(warning.recommended_action, 'No recommended action provided')}`,
      `Blocking status: ${blockingStatus}`,
    ].join(' | ')
  }

  function formatEventTimestamp(value) {
    if (typeof value !== 'string' || !value.trim()) return 'Recorded time unavailable'
    const timestamp = value.trim()
    const hasTimezone = /(?:z|[+-]\d{2}:?\d{2})$/i.test(timestamp)
    const date = new Date(hasTimezone ? timestamp : `${timestamp}Z`)
    if (Number.isNaN(date.getTime())) return 'Recorded time unavailable'
    return `Recorded: ${date.toISOString().replace('T', ' ').replace(/\.\d{3}Z$/, ' UTC')}`
  }

  function buildExactHostRules(entries, now = Date.now()) {
    const eligible = new Map()
    for (const entry of Array.isArray(entries) ? entries : []) {
      const domain = normalizeDomain(entry && entry.domain)
      const expiresAt = Date.parse(entry && entry.expires_at)
      if (!domain || !Number.isFinite(expiresAt) || expiresAt <= now) continue
      if (entry.threat_category !== 'MALWARE' && entry.threat_category !== 'PIRACY') continue
      eligible.set(domain, { ...entry, domain, expiresAt })
    }

    const selected = [...eligible.values()]
      .sort((left, right) => left.domain.localeCompare(right.domain))
      .slice(0, MAX_DOMAINS)
    const rules = []
    selected.forEach((entry, index) => {
      const firstId = FIRST_RULE_ID + index * 2
      for (const scheme of ['http', 'https']) {
        rules.push({
          id: firstId + (scheme === 'https' ? 1 : 0),
          priority: 1,
          action: { type: 'block' },
          condition: {
            urlFilter: `|${scheme}://${entry.domain}^`,
            resourceTypes: ['main_frame'],
          },
        })
      }
    })
    return {
      rules,
      truncated: eligible.size > selected.length,
      entries: selected.map(({ domain, expiresAt, source, threat_category: category }) => ({
        domain,
        expiresAt,
        source,
        category,
      })),
    }
  }

  const api = {
    FIRST_RULE_ID,
    MAX_DOMAINS,
    normalizeDomain,
    domainFromNavigationUrl,
    formatWarningDetails,
    formatEventTimestamp,
    buildExactHostRules,
  }
  root.TrustGuardProtection = api
  if (typeof module !== 'undefined' && module.exports) module.exports = api
})(globalThis)
