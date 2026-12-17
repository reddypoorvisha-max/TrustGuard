importScripts('i18n.js', 'protection-utils.js')

const API_BASE = 'http://127.0.0.1:8001'
const EXTENSION_VERSION = chrome.runtime.getManifest().version
const HEARTBEAT_ALARM = 'trustguard-protection-heartbeat'
const FEED_REFRESH_ALARM = 'trustguard-threat-feed-refresh'
const WARNINGS_KEY = 'trustguard-warning-times'
const RULES_META_KEY = 'trustguard-block-rule-metadata'
const SYNC_ERROR_KEY = 'trustguard-block-rule-sync-error'
const LANGUAGE_KEY = 'trustguard-language'
const WARNING_INTERVAL_MS = 24 * 60 * 60 * 1000
const UNAVAILABLE_WARNING_INTERVAL_MS = 30 * 60 * 1000
const MAX_TRACKED_WARNINGS = 500

let currentRuleCount = 0
let currentSyncError = null

async function requestApi(path, options = {}) {
  const controller = new AbortController()
  const timeout = setTimeout(() => controller.abort(), 10000)
  try {
    const response = await fetch(`${API_BASE}${path}`, {
      ...options,
      signal: controller.signal,
      headers: {
        ...(options.headers || {}),
        ...(options.body ? { 'Content-Type': 'application/json' } : {}),
      },
    })
    if (!response.ok) {
      let detail = `TrustGuard backend returned HTTP ${response.status}.`
      try {
        const payload = await response.json()
        if (typeof payload.detail === 'string') detail = payload.detail
      } catch {
        // Keep the explicit HTTP status when the server response is not JSON.
      }
      throw new Error(detail)
    }
    if (response.status === 204) return null
    return response.json()
  } finally {
    clearTimeout(timeout)
  }
}

async function reportHeartbeat(syncError = currentSyncError) {
  try {
    await requestApi('/api/protection/heartbeat', {
      method: 'POST',
      body: JSON.stringify({
        extension_version: EXTENSION_VERSION,
        rule_count: currentRuleCount,
        sync_error: syncError,
      }),
    })
  } catch (error) {
    console.warn('TrustGuard heartbeat failed:', error.message)
  }
}

async function expireLocalRules() {
  const stored = await chrome.storage.local.get(RULES_META_KEY)
  const metadata = stored[RULES_META_KEY] || []
  const expiredIds = new Set()
  const remaining = []
  for (const entry of metadata) {
    if (entry.expiresAt <= Date.now()) {
      entry.ruleIds.forEach((id) => expiredIds.add(id))
    } else {
      remaining.push(entry)
    }
  }
  if (expiredIds.size) {
    await chrome.declarativeNetRequest.updateDynamicRules({ removeRuleIds: [...expiredIds] })
    await chrome.storage.local.set({ [RULES_META_KEY]: remaining })
  }
  currentRuleCount = Math.floor((await chrome.declarativeNetRequest.getDynamicRules()).length / 2)
}

async function syncBlockRules() {
  try {
    const entries = await requestApi('/api/protection/blocked-domains')
    const result = TrustGuardProtection.buildExactHostRules(entries)
    const currentRules = await chrome.declarativeNetRequest.getDynamicRules()
    await chrome.declarativeNetRequest.updateDynamicRules({
      removeRuleIds: currentRules.map((rule) => rule.id),
      addRules: result.rules,
    })
    const metadata = result.entries.map((entry, index) => ({
      domain: entry.domain,
      expiresAt: entry.expiresAt,
      ruleIds: [TrustGuardProtection.FIRST_RULE_ID + index * 2, TrustGuardProtection.FIRST_RULE_ID + index * 2 + 1],
    }))
    await chrome.storage.local.set({
      [RULES_META_KEY]: metadata,
    })
    currentRuleCount = result.entries.length
    currentSyncError = result.truncated
      ? `Chrome's rule limit permits only ${TrustGuardProtection.MAX_DOMAINS} exact hosts at a time.`
      : null
    await chrome.storage.local.set({ [SYNC_ERROR_KEY]: currentSyncError })
    return result
  } catch (error) {
    currentSyncError = error.message || 'Block rules could not be synchronized.'
    await chrome.storage.local.set({ [SYNC_ERROR_KEY]: currentSyncError })
    await expireLocalRules()
    throw error
  }
}

async function refreshThreatSources() {
  try {
    await requestApi('/api/protection/feeds/refresh', { method: 'POST' })
  } catch (error) {
    console.warn('TrustGuard source refresh failed:', error.message)
  }
}

async function reportEventRuleStatus(eventId, installed) {
  try {
    await requestApi(`/api/protection/events/${eventId}/rule-status`, {
      method: 'POST',
      body: JSON.stringify({ installed }),
    })
  } catch (error) {
    console.warn('TrustGuard could not record block-rule status:', error.message)
  }
}

async function warningAlreadyShown(key, interval) {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(key))
  const storageKey = [...new Uint8Array(digest)].map((byte) => byte.toString(16).padStart(2, '0')).join('')
  const stored = await chrome.storage.local.get(WARNINGS_KEY)
  const warnings = stored[WARNINGS_KEY] || {}
  const now = Date.now()
  if (warnings[storageKey] && now - warnings[storageKey] < interval) return true
  warnings[storageKey] = now
  const entries = Object.entries(warnings)
    .sort((left, right) => right[1] - left[1])
    .slice(0, MAX_TRACKED_WARNINGS)
  await chrome.storage.local.set({ [WARNINGS_KEY]: Object.fromEntries(entries) })
  return false
}

async function showAssessmentNotification(result) {
  await chrome.storage.local.set({
    'trustguard-last-assessment': {
      domain: result.domain,
      decision: result.decision,
      explanation: result.explanation,
      at: Date.now(),
    },
  })
  if (result.decision === 'LOW_RISK') return
  const isUnavailable = result.decision === 'SERVICE_UNAVAILABLE'
  const key = isUnavailable ? 'service-unavailable' : `${result.decision}:${result.domain}`
  const interval = isUnavailable ? UNAVAILABLE_WARNING_INTERVAL_MS : WARNING_INTERVAL_MS
  if (await warningAlreadyShown(key, interval)) return

  const storedLanguage = await chrome.storage.local.get(LANGUAGE_KEY)
  const language = TrustGuardI18n.normalizeLanguage(storedLanguage[LANGUAGE_KEY])
  const t = (name) => TrustGuardI18n.t(language, name)
  const isGoogle = result.detection_source === 'Google Safe Browsing'
  const notificationId = isGoogle ? `trustguard-google-${result.domain}` : `trustguard-${key}`
  const title = result.decision === 'CONFIRMED_MALICIOUS'
    ? `TrustGuard: ${t('knownThreat')}`
    : result.decision === 'CONFIRMED_PIRACY'
      ? `TrustGuard: ${t('reviewedPolicy')}`
      : isUnavailable
        ? `TrustGuard: ${t('verifyUnavailable')}`
        : `TrustGuard: ${t('caution')}`
  let message = `${result.domain} · ${TrustGuardI18n.formatWarningDetails(language, result)}`
  if (result.blocking_permitted && result.rule_sync_succeeded) {
    message += ` ${t('afterNavigation')}`
  } else if (result.blocking_permitted) {
    message += ` ${t('afterNavigationNoSync')}`
  }
  if (result.decision === 'CONFIRMED_PIRACY' && result.recommended_alternatives?.length) {
    message += ` ${t('verifiedAlternatives')}: ${result.recommended_alternatives.join(', ')}.`
  } else if (result.decision === 'CONFIRMED_PIRACY') {
    message += ` ${TrustGuardI18n.translateText(language, result.alternatives_message || t('noAlternative'))}`
  }
  if (isGoogle) {
    message += ` ${t('googleAdvisory')}`
  }
  try {
    await chrome.notifications.create(notificationId, {
      type: 'basic',
      iconUrl: 'popup-icon.png',
      title,
      message: message.slice(0, 500),
      priority: 1,
      buttons: isGoogle ? [{ title: t('googleButton') }] : [],
    })
  } catch (error) {
    console.warn('TrustGuard notification could not be shown:', error.message)
  }
}

async function assessDomain(domain) {
  try {
    const result = await requestApi('/api/protection/assess', {
      method: 'POST',
      body: JSON.stringify({ domain }),
    })
    if (result.blocking_permitted) {
      let installed = false
      try {
        const syncResult = await syncBlockRules()
        installed = syncResult.entries.some((entry) => entry.domain === domain)
        result.rule_sync_succeeded = installed
      } catch {
        result.rule_sync_succeeded = false
        await reportHeartbeat(currentSyncError)
      }
      if (result.event_id) await reportEventRuleStatus(result.event_id, installed)
    }
    await showAssessmentNotification(result)
    await reportHeartbeat()
  } catch (error) {
    console.warn('TrustGuard could not assess a visited host:', error.message)
    await showAssessmentNotification({
      decision: 'SERVICE_UNAVAILABLE',
      domain,
      explanation: 'The backend could not verify this domain.',
      blocking_permitted: false,
    })
    await reportHeartbeat(error.message)
  }
}

async function initializeProtection() {
  await expireLocalRules()
  await refreshThreatSources()
  try {
    await syncBlockRules()
  } catch (error) {
    console.warn('TrustGuard block-rule sync failed:', error.message)
  }
  await reportHeartbeat()
  chrome.alarms.create(HEARTBEAT_ALARM, { periodInMinutes: 1 })
  chrome.alarms.create(FEED_REFRESH_ALARM, { periodInMinutes: 720 })
}

chrome.webNavigation.onCommitted.addListener((details) => {
  if (details.frameId !== 0) return
  const domain = TrustGuardProtection.domainFromNavigationUrl(details.url)
  if (domain) void assessDomain(domain)
})

chrome.runtime.onInstalled.addListener(() => {
  void initializeProtection()
})

chrome.runtime.onStartup.addListener(() => {
  void initializeProtection()
})

chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === FEED_REFRESH_ALARM) {
    void refreshThreatSources()
    return
  }
  if (alarm.name !== HEARTBEAT_ALARM) return
  void (async () => {
    await expireLocalRules()
    try {
      await syncBlockRules()
    } catch (error) {
      console.warn('TrustGuard periodic rule sync failed:', error.message)
    }
    await reportHeartbeat()
  })()
})

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  if (message && message.type === 'trustguard-refresh-status') {
    void Promise.all([
      syncBlockRules().catch((error) => ({ error: error.message })),
      requestApi('/api/protection/status').catch((error) => ({ error: error.message })),
      requestApi('/api/protection/events?limit=10').catch((error) => ({ error: error.message })),
      requestApi('/api/protection/blocked-domains').catch((error) => ({ error: error.message })),
    ]).then(([sync, status, events, blocked]) => {
      sendResponse({ sync, status, events, blocked })
    })
    return true
  }
  return false
})

chrome.notifications.onButtonClicked.addListener((notificationId, buttonIndex) => {
  if (buttonIndex === 0 && notificationId.startsWith('trustguard-google-')) {
    void chrome.tabs.create({ url: 'https://developers.google.com/safe-browsing/v4/advisory' })
  }
})
