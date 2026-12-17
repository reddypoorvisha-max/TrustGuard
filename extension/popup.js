const API_URL = 'http://127.0.0.1:8001/api/browse/check';
const API_BASE = 'http://127.0.0.1:8001';
const DASHBOARD_URL = 'http://localhost:5173/';

const currentUrlElement = document.getElementById('currentUrl');
const schemeBadge = document.getElementById('schemeBadge');
const scanButton = document.getElementById('scanButton');
const buttonLabel = document.getElementById('buttonLabel');
const spinner = document.getElementById('spinner');
const statusText = document.getElementById('statusText');
const errorPanel = document.getElementById('errorPanel');
const errorMessage = document.getElementById('errorMessage');
const resultPanel = document.getElementById('resultPanel');
const riskLevel = document.getElementById('riskLevel');
const riskScore = document.getElementById('riskScore');
const reasonsList = document.getElementById('reasonsList');
const limitationsText = document.getElementById('limitationsText');
const monitoringStatus = document.getElementById('monitoringStatus');
const verificationStatus = document.getElementById('verificationStatus');
const lastAssessmentStatus = document.getElementById('lastAssessmentStatus');
const ruleSyncStatus = document.getElementById('ruleSyncStatus');
const recentWarnings = document.getElementById('recentWarnings');
const blockedDomains = document.getElementById('blockedDomains');
const languageSelector = document.getElementById('languageSelector');

const LANGUAGE_KEY = 'trustguard-language';
let language = 'en';
let currentUrl = '';

function t(key) {
  return TrustGuardI18n.t(language, key);
}

function applyLanguage() {
  document.documentElement.lang = language;
  document.querySelectorAll('[data-i18n]').forEach((element) => {
    element.textContent = t(element.dataset.i18n);
  });
  languageSelector.replaceChildren();
  TrustGuardI18n.languages.forEach((code) => {
    const option = document.createElement('option');
    option.value = code;
    option.textContent = TrustGuardI18n.labels[code];
    languageSelector.appendChild(option);
  });
  languageSelector.value = language;
}

function localStatus(value) {
  const statuses = {
    Active: { en: 'Active', kn: 'ಸಕ್ರಿಯ', hi: 'सक्रिय', te: 'సక్రియం' },
    Inactive: { en: 'Inactive', kn: 'ನಿಷ್ಕ್ರಿಯ', hi: 'निष्क्रिय', te: 'నిష్క్రియం' },
    Warning: { en: 'Warning', kn: 'ಎಚ್ಚರಿಕೆ', hi: 'चेतावनी', te: 'హెచ్చరిక' },
    Unavailable: { en: t('unavailable'), kn: 'ಲಭ್ಯವಿಲ್ಲ', hi: 'उपलब्ध नहीं', te: 'అందుబాటులో లేదు' },
  };
  return statuses[value]?.[language] || String(value || '');
}

function isSupportedWebsiteUrl(url) {
  if (!url) return false;
  try {
    const parsed = new URL(url);
    return parsed.protocol === 'http:' || parsed.protocol === 'https:';
  } catch {
    return false;
  }
}

function setLoading(isLoading) {
  scanButton.disabled = isLoading;
  buttonLabel.textContent = isLoading ? t('scanning') : t('scanCurrent');
  spinner.hidden = !isLoading;
}

function showError(message) {
  errorPanel.hidden = false;
  resultPanel.hidden = true;
  errorMessage.textContent = message;
  statusText.textContent = t('scanFailed');
}

function clearResult() {
  errorPanel.hidden = true;
  resultPanel.hidden = true;
}

async function getActiveTabUrl() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!tab || !tab.url) {
    return '';
  }
  return tab.url;
}

async function loadCurrentUrl() {
  try {
    currentUrl = await getActiveTabUrl();
  } catch {
    currentUrl = '';
  }

  if (!currentUrl) {
    currentUrlElement.textContent = t('noActiveTab');
    schemeBadge.textContent = t('unavailable');
    scanButton.disabled = true;
    return;
  }

  const parsedUrl = new URL(currentUrl);
  currentUrlElement.textContent = parsedUrl.origin;
  if (!isSupportedWebsiteUrl(currentUrl)) {
    schemeBadge.textContent = t('unsupported');
    statusText.textContent = t('unsupportedPage');
    scanButton.disabled = true;
  } else {
    const protocol = parsedUrl.protocol;
    schemeBadge.textContent = protocol === 'https:' ? 'HTTPS' : 'HTTP';
  }
}

function applyRiskStyle(level) {
  riskLevel.className = 'risk-level';
  const normalized = String(level || 'Unknown').toLowerCase();
  if (normalized === 'low') riskLevel.classList.add('risk-low');
  else if (normalized === 'medium') riskLevel.classList.add('risk-medium');
  else if (normalized === 'high') riskLevel.classList.add('risk-high');
  else riskLevel.classList.add('risk-unknown');
}

async function scanCurrentWebsite() {
  clearResult();

  if (!isSupportedWebsiteUrl(currentUrl)) {
    showError(t('chromePageRestriction'));
    return;
  }

  setLoading(true);
  statusText.textContent = t('connectingBackend');

  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 10000);

  try {
    const parsedUrl = new URL(currentUrl);
    const response = await fetch(API_URL, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url: `${parsedUrl.origin}/` }),
      signal: controller.signal,
    });

    const payload = await response.json().catch(() => null);

    if (!response.ok) {
        const detail = payload && typeof payload.detail === 'string'
          ? TrustGuardI18n.translateText(language, payload.detail)
          : t('backendRejected');
        showError(detail);
      return;
    }

    const level = payload.risk_level || 'Unknown';
    const score = Number.isFinite(payload.risk_score) ? payload.risk_score : 0;
    const reasons = Array.isArray(payload.reasons) ? payload.reasons : [t('noWarningDetails')];

    riskLevel.textContent = TrustGuardI18n.translateRisk(language, level);
    riskScore.textContent = String(score);
    applyRiskStyle(level);

    reasonsList.replaceChildren();
    reasons.forEach((reason) => {
      const item = document.createElement('li');
      item.textContent = TrustGuardI18n.translateText(language, reason);
      reasonsList.appendChild(item);
    });

    const limitations = Array.isArray(payload.limitations)
      ? payload.limitations.map((limitation) => TrustGuardI18n.translateText(language, limitation)).join(' ')
      : t('limitations');
    limitationsText.textContent = `${TrustGuardI18n.translateText(language, payload.scan_method || 'Transparent heuristic URL analysis')}. ${limitations}`;

    resultPanel.hidden = false;
    statusText.textContent = t('lastScanComplete');
  } catch (error) {
    if (error && error.name === 'AbortError') {
      showError(t('backendTimeout'));
    } else {
      showError(t('backendUnavailable'));
    }
  } finally {
    clearTimeout(timeout);
    setLoading(false);
  }
}

function addListMessage(list, message) {
  const item = document.createElement('li');
  item.textContent = message;
  list.replaceChildren(item);
}

function renderList(list, entries, toText) {
  list.replaceChildren();
  if (!Array.isArray(entries) || entries.length === 0) {
    addListMessage(list, t('noEvents'));
    return;
  }
  entries.forEach((entry) => {
    const item = document.createElement('li');
    item.textContent = toText(entry);
    list.appendChild(item);
  });
}

async function loadProtectionStatus() {
  try {
    const [statusResponse, eventsResponse, blockedResponse, localState] = await Promise.all([
      fetch(`${API_BASE}/api/protection/status`),
      fetch(`${API_BASE}/api/protection/events?limit=10`),
      fetch(`${API_BASE}/api/protection/blocked-domains`),
      chrome.storage.local.get([
        'trustguard-block-rule-metadata',
        'trustguard-block-rule-sync-error',
        'trustguard-last-assessment',
      ]),
    ]);
    if (!statusResponse.ok || !eventsResponse.ok || !blockedResponse.ok) {
      throw new Error(t('statusUnavailable'));
    }
    const [status, events, blocked] = await Promise.all([
      statusResponse.json(),
      eventsResponse.json(),
      blockedResponse.json(),
    ]);
    monitoringStatus.textContent = `${t('monitoring')}: ${localStatus(status.background_monitoring_status)}`;
    verificationStatus.textContent = `${t('protectionLive')}: ${localStatus(status.protection_status)}`;
    const localRules = localState['trustguard-block-rule-metadata'] || [];
    const syncError = localState['trustguard-block-rule-sync-error'];
    const lastAssessment = localState['trustguard-last-assessment'];
    lastAssessmentStatus.textContent = lastAssessment
      ? `${t('latestAssessment')}: ${lastAssessment.domain}: ${TrustGuardI18n.translateText(language, lastAssessment.explanation)}`
      : `${t('latestAssessment')}: ${t('noneAvailable')}`;
    ruleSyncStatus.textContent = syncError
      ? `${t('ruleSyncWarning')}: ${TrustGuardI18n.translateText(language, syncError)}`
      : `${localRules.length} ${t('storedRules')}`;
    renderList(
      recentWarnings,
      events.slice(0, 5),
      (event) => {
        const label = event.assessment_decision === 'SERVICE_UNAVAILABLE'
          ? t('historicalUnavailable')
          : TrustGuardI18n.translateDecision(language, event.assessment_decision);
        return `${label} · ${event.domain} · ${TrustGuardI18n.formatTimestamp(language, event.created_at)} · ${TrustGuardI18n.formatWarningDetails(language, event)}`;
      },
    );
    renderList(blockedDomains, blocked.slice(0, 10), (entry) => `${entry.domain} · ${entry.threat_category} · ${entry.source}`);
    const googleEvent = events.find((event) => event.evidence_source === 'Google Safe Browsing');
    if (googleEvent) {
      const item = document.createElement('li');
      const link = document.createElement('a');
      link.href = 'https://developers.google.com/safe-browsing/v4/advisory';
      link.target = '_blank';
      link.rel = 'noopener noreferrer';
      link.textContent = t('googleLink');
      item.appendChild(link);
      recentWarnings.appendChild(item);
    }
  } catch (error) {
    monitoringStatus.textContent = `${t('monitoring')}: ${t('statusUnavailable')}`;
    verificationStatus.textContent = `${t('protectionLive')}: ${t('verificationUnavailable')}`;
    const localState = await chrome.storage.local.get('trustguard-last-assessment');
    const lastAssessment = localState['trustguard-last-assessment'];
    lastAssessmentStatus.textContent = lastAssessment
      ? `${t('latestAssessment')}: ${lastAssessment.domain}: ${TrustGuardI18n.translateText(language, lastAssessment.explanation)}`
      : `${t('latestAssessment')}: ${t('noneAvailable')}`;
    ruleSyncStatus.textContent = TrustGuardI18n.translateText(language, error.message || t('statusUnavailable'));
    addListMessage(recentWarnings, t('eventsUnavailable'));
    addListMessage(blockedDomains, t('rulesUnavailable'));
  }
}

scanButton.addEventListener('click', scanCurrentWebsite);
languageSelector.addEventListener('change', async () => {
  const selected = TrustGuardI18n.normalizeLanguage(languageSelector.value);
  try {
    await chrome.storage.local.set({ [LANGUAGE_KEY]: selected });
    language = selected;
    applyLanguage();
    await Promise.all([loadCurrentUrl(), loadProtectionStatus()]);
  } catch (error) {
    console.error('TrustGuard could not save the extension language preference:', error);
    statusText.textContent = t('statusUnavailable');
  }
});
document.getElementById('dashboardLink').addEventListener('click', (event) => {
  event.preventDefault();
  chrome.tabs.create({ url: DASHBOARD_URL });
});

async function initializePopup() {
  try {
    const stored = await chrome.storage.local.get(LANGUAGE_KEY);
    language = TrustGuardI18n.normalizeLanguage(stored[LANGUAGE_KEY]);
  } catch (error) {
    console.error('TrustGuard could not read the extension language preference:', error);
  }
  applyLanguage();
  await Promise.all([loadCurrentUrl(), loadProtectionStatus()]);
}

void initializePopup();
