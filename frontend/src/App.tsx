
import axios from 'axios'
import { useEffect, useState, type FormEvent } from 'react'
import './App.css'
import SafeAlternativeManagement from './components/SafeAlternativeManagement'
import {
  checkWebsite,
  getDashboardStats,
  getRecentDownloadScans,
  getRecentWebsiteScans,
  scanDownload,
  analyzeMessage,
  getRecentAIAnalyses,
  getProtectionStatus,
  getProtectionEvents,
  getBlockedDomains,
  getProtectionFeeds,
  getProtectionSettings,
  updateProtectionSettings,
  refreshProtectionFeeds,
  getPiracyCatalogue,
  getProtectionAlternatives,
  type AIAnalysisHistory,
  type AIAnalysisResult,
  type BrowseCheckResponse,
  type DownloadScanHistory,
  type DownloadScanResult,
  type DashboardStats,
  type WebsiteScan,
  type ProtectionEvent,
  type BlockedDomain,
  type ProtectionStatus,
  type ProtectionSettings,
  type ThreatFeedStatus,
  type PiracyCatalogueEntry,
  type SafeAlternative,
} from './services/api'
import {
  isLanguage,
  languageOptions,
  localeCodes,
  translate,
  translateRisk,
  translateStatus,
  translateText,
  type Language,
} from './i18n'
import {
  ShieldCheck, LayoutDashboard, Globe, Download,
  Bot, Shield, History, Settings, Bell,
  CheckCircle2, AlertTriangle, Activity, Menu
} from 'lucide-react'

const LANGUAGE_STORAGE_KEY = 'trustguard-language'

const navigation = [
  { name: 'Dashboard', label: 'dashboard' as const, icon: LayoutDashboard },
  { name: 'BrowseSafe', label: 'browseSafe' as const, icon: Globe },
  { name: 'DownloadGuard', label: 'downloadGuard' as const, icon: Download },
  { name: 'AIGuard', label: 'aiGuard' as const, icon: Bot },
  { name: 'SmartShield', label: 'smartShield' as const, icon: Shield },
  { name: 'Scan History', label: 'scanHistory' as const, icon: History },
  { name: 'Settings', label: 'settings' as const, icon: Settings },
]

function LanguageSelector({
  language,
  onChange,
  className,
}: {
  language: Language
  onChange: (language: Language) => void
  className: string
}) {
  return (
    <select
      value={language}
      onChange={(event) => {
        if (isLanguage(event.target.value)) onChange(event.target.value)
      }}
      className={className}
      aria-label={translate(language, 'languageSelectAria')}
    >
      {languageOptions.map((option) => (
        <option key={option.code} value={option.code}>{option.label}</option>
      ))}
    </select>
  )
}

type AlternativeRecommendationStatus = 'hidden' | 'loading' | 'available' | 'none' | 'error'

type SaferAlternativeDemoCategory = 'education' | 'shopping' | 'news' | 'generalInformation'

const saferAlternativeDemoDestinations: Record<SaferAlternativeDemoCategory, string> = {
  education: 'https://www.khanacademy.org/',
  shopping: 'https://www.amazon.in/',
  news: 'https://www.bbc.com/news',
  generalInformation: 'https://www.wikipedia.org/',
}

const saferAlternativeDemoCategoryLabels: Record<
  SaferAlternativeDemoCategory,
  'demoEducation' | 'demoShopping' | 'demoNews' | 'demoGeneralInformation'
> = {
  education: 'demoEducation',
  shopping: 'demoShopping',
  news: 'demoNews',
  generalInformation: 'demoGeneralInformation',
}

function isSaferAlternativeDemoCategory(value: string): value is SaferAlternativeDemoCategory {
  return Object.prototype.hasOwnProperty.call(saferAlternativeDemoDestinations, value)
}

function getVerifiedAlternativeUrl(alternative: SafeAlternative) {
  const domain = alternative.domain.trim().toLowerCase().replace(/\.$/, '')
  if (!domain) return null

  try {
    const url = new URL(`https://${domain}/`)
    if (url.protocol !== 'https:' || url.hostname !== domain || url.username || url.password || url.port) return null
    return url.href
  } catch {
    return null
  }
}

function hasCurrentReviewedPiracyEntry(domain: string, catalogue: PiracyCatalogueEntry[]) {
  const hostname = domain.toLowerCase().replace(/\.$/, '')
  const now = Date.now()
  const reviewWindow = 90 * 24 * 60 * 60 * 1000

  return catalogue.some((entry) => {
    const reviewedAt = Date.parse(entry.reviewed_at)
    return entry.domain.toLowerCase().replace(/\.$/, '') === hostname
      && entry.classification_status === 'confirmed'
      && Number.isFinite(reviewedAt)
      && reviewedAt <= now
      && now - reviewedAt <= reviewWindow
  })
}

function VerifiedAlternativeRecommendations({
  language,
  alternatives,
  status,
}: {
  language: Language
  alternatives: SafeAlternative[]
  status: Exclude<AlternativeRecommendationStatus, 'hidden'>
}) {
  const t = (key: Parameters<typeof translate>[1]) => translate(language, key)

  return (
    <section className="verified-alternatives" aria-label={t('verifiedAlternatives')}>
      <div className="verified-alternatives-heading">
        <h4>{t('verifiedAlternatives')}</h4>
        {status === 'available' && alternatives.length > 0 && (
          <span className="verified-alternatives-badge">{t('verified')}</span>
        )}
      </div>
      {status === 'loading' ? (
        <p role="status">{t('checkingVerifiedAlternatives')}</p>
      ) : status === 'error' ? (
        <p role="status">{t('verifiedAlternativesUnavailable')}</p>
      ) : status === 'none' || alternatives.length === 0 ? (
        <p>{t('noVerifiedAlternative')}</p>
      ) : (
        <div className="verified-alternative-list">
          {alternatives.map((alternative) => {
            const url = getVerifiedAlternativeUrl(alternative)
            if (!url) return null
            return (
              <article className="verified-alternative-card" key={`${alternative.category}-${alternative.domain}`}>
                <strong>{alternative.service_name}</strong>
                <span className="verified-alternative-url">{t('verifiedUrl')}: {url}</span>
                <p>{alternative.reason}</p>
                <span className="verified-alternative-source">{t('verifiedBy')} {alternative.source_name}</span>
                <a href={url} target="_blank" rel="noopener noreferrer">
                  {t('openVerifiedAlternative')}
                </a>
              </article>
            )
          })}
        </div>
      )}
    </section>
  )
}

function apiErrorMessage(error: unknown, fallback: string) {
  if (axios.isAxiosError<{ detail?: string }>(error)) {
    return error.response?.data.detail || fallback
  }
  return fallback
}

function isReviewerCallback() {
  const callback = new URLSearchParams(window.location.search)
  return callback.has('code') && callback.has('state')
}

function App() {
  const [landingVisible, setLandingVisible] = useState(() => !isReviewerCallback())
  const [active, setActive] = useState(() => isReviewerCallback() ? 'Settings' : 'Dashboard')
  const [language, setLanguage] = useState<Language>(() => {
    try {
      const savedLanguage = window.localStorage.getItem(LANGUAGE_STORAGE_KEY)
      return isLanguage(savedLanguage) ? savedLanguage : 'en'
    } catch (error) {
      console.warn('TrustGuard could not read the saved language preference:', error)
      return 'en'
    }
  })
  const t = (key: Parameters<typeof translate>[1]) => translate(language, key)
  const [menuOpen, setMenuOpen] = useState(false)
  const [stats, setStats] = useState<DashboardStats>({
    websites_checked: 0,
    downloads_scanned: 0,
    threats_detected: 0,
    ai_analyses: 0,
    protection_status: 'Loading...',
  })
  const [statsLoaded, setStatsLoaded] = useState(false)
  const [activityLoaded, setActivityLoaded] = useState(false)
  const [feedsLoaded, setFeedsLoaded] = useState(false)

  const [backendStatus, setBackendStatus] = useState<'Connecting' | 'Connected' | 'Disconnected'>('Connecting')
  const [websiteUrl, setWebsiteUrl] = useState('')
  const [browseResult, setBrowseResult] = useState<BrowseCheckResponse | null>(null)
  const [browseAlternatives, setBrowseAlternatives] = useState<SafeAlternative[]>([])
  const [browseAlternativesStatus, setBrowseAlternativesStatus] = useState<AlternativeRecommendationStatus>('hidden')
  const [recentScans, setRecentScans] = useState<WebsiteScan[]>([])
  const [browseLoading, setBrowseLoading] = useState(false)
  const [browseError, setBrowseError] = useState('')
  const [selectedFile, setSelectedFile] = useState<File | null>(null)
  const [downloadResult, setDownloadResult] = useState<DownloadScanResult | null>(null)
  const [recentDownloads, setRecentDownloads] = useState<DownloadScanHistory[]>([])
  const [downloadLoading, setDownloadLoading] = useState(false)
  const [downloadError, setDownloadError] = useState('')
  const [messageText, setMessageText] = useState('')
  const [messageCategory, setMessageCategory] = useState('SMS')
  const [aiResult, setAiResult] = useState<AIAnalysisResult | null>(null)
  const [recentAIAnalyses, setRecentAIAnalyses] = useState<AIAnalysisHistory[]>([])
  const [aiLoading, setAiLoading] = useState(false)
  const [aiError, setAiError] = useState('')
  const [protectionStatus, setProtectionStatus] = useState<ProtectionStatus | null>(null)
  const [protectionEvents, setProtectionEvents] = useState<ProtectionEvent[]>([])
  const [blockedDomains, setBlockedDomains] = useState<BlockedDomain[]>([])
  const [protectionFeeds, setProtectionFeeds] = useState<ThreatFeedStatus[]>([])
  const [protectionSettings, setProtectionSettings] = useState<ProtectionSettings | null>(null)
  const [piracyCatalogue, setPiracyCatalogue] = useState<PiracyCatalogueEntry[]>([])
  const [verifiedAlternatives, setVerifiedAlternatives] = useState<SafeAlternative[]>([])
  const [protectionDemoVisible, setProtectionDemoVisible] = useState(false)
  const [demoWebsiteUrl, setDemoWebsiteUrl] = useState('')
  const [demoCategory, setDemoCategory] = useState<SaferAlternativeDemoCategory>('generalInformation')
  const [demoInputError, setDemoInputError] = useState('')
  const [demoRecommendation, setDemoRecommendation] = useState<{
    websiteUrl: string
    category: SaferAlternativeDemoCategory
  } | null>(null)
  const [protectionLoading, setProtectionLoading] = useState(false)
  const [protectionError, setProtectionError] = useState('')
  const [protectionActionError, setProtectionActionError] = useState('')
  const [feedsRefreshing, setFeedsRefreshing] = useState(false)
  const [settingsSaving, setSettingsSaving] = useState(false)
  const [googleConsent, setGoogleConsent] = useState(false)

  const submitSaferAlternativeDemo = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault()
    const submittedUrl = demoWebsiteUrl.trim()
    if (!submittedUrl) {
      setDemoInputError(t('demoUrlRequired'))
      setDemoRecommendation(null)
      return
    }

    setDemoInputError('')
    setDemoRecommendation({ websiteUrl: submittedUrl, category: demoCategory })
  }

useEffect(() => {
  document.documentElement.lang = language
  document.title = translate(language, 'documentTitle')
  try {
    window.localStorage.setItem(LANGUAGE_STORAGE_KEY, language)
  } catch (error) {
    console.warn('TrustGuard could not save the language preference:', error)
  }
}, [language])

useEffect(() => {
  getDashboardStats()
    .then((data) => {
      setStats(data)
      setStatsLoaded(true)
      setBackendStatus('Connected')
    })
    .catch((error) => {
      console.error('Backend connection failed:', error)
      setBackendStatus('Disconnected')
      setStatsLoaded(false)
    })
}, [])

useEffect(() => {
  if (active === 'BrowseSafe') {
    getRecentWebsiteScans()
      .then(setRecentScans)
      .catch((error) => {
        console.error('Unable to load website scans:', error)
      })
  }
  if (active === 'DownloadGuard') {
    getRecentDownloadScans()
      .then(setRecentDownloads)
      .catch((error) => {
        console.error('Unable to load download scans:', error)
      })
  }
  if (active === 'AIGuard') {
    getRecentAIAnalyses()
      .then(setRecentAIAnalyses)
      .catch((error) => {
        console.error('Unable to load AI analyses:', error)
      })
  }
}, [active])

useEffect(() => {
  if (active !== 'SmartShield') return
  let cancelled = false
  Promise.all([
    getProtectionStatus(),
    getProtectionEvents(),
    getBlockedDomains(),
    getProtectionFeeds(),
    getProtectionSettings(),
    getPiracyCatalogue(),
    getProtectionAlternatives('piracy'),
  ])
    .then(([status, events, blocked, feeds, settings, catalogue, alternatives]) => {
      if (cancelled) return
      setProtectionStatus(status)
      setProtectionEvents(events)
      setBlockedDomains(blocked)
      setProtectionFeeds(feeds)
      setProtectionSettings(settings)
      setPiracyCatalogue(catalogue)
      setVerifiedAlternatives(alternatives)
    })
    .catch((error: unknown) => {
      if (!cancelled) {
        setProtectionError(apiErrorMessage(error, 'Protection data could not be loaded from the backend.'))
      }
    })
    .finally(() => {
      if (!cancelled) setProtectionLoading(false)
    })
  return () => {
    cancelled = true
  }
}, [active])

useEffect(() => {
  if (active !== 'Dashboard') return
  getProtectionStatus()
    .then(setProtectionStatus)
    .catch((error: unknown) => {
      console.error('Unable to load protection status:', error)
      setProtectionStatus({
        protection_status: 'Unavailable',
        background_monitoring_status: 'Inactive',
        rule_sync_status: 'Unavailable',
        extension_last_seen_at: null,
        blocked_domains_count: 0,
        uncertain_warnings: 0,
        piracy_classifications: 0,
        last_feed_update: null,
        piracy_blocking_enabled: false,
        google_disclosure_acknowledged: false,
        sources: [],
        limitations: [],
      })
    })
  getProtectionEvents(5)
    .then((events) => {
      setProtectionEvents(events)
      setActivityLoaded(true)
    })
    .catch((error: unknown) => {
      console.error('Unable to load protection activity:', error)
      setActivityLoaded(false)
    })
  getProtectionFeeds()
    .then((feeds) => {
      setProtectionFeeds(feeds)
      setFeedsLoaded(true)
    })
    .catch((error: unknown) => {
      console.error('Unable to load protection feeds:', error)
      setFeedsLoaded(false)
    })
}, [active])

const reloadProtectionData = async () => {
  const [status, events, blocked, feeds, settings, catalogue, alternatives] = await Promise.all([
    getProtectionStatus(),
    getProtectionEvents(),
    getBlockedDomains(),
    getProtectionFeeds(),
    getProtectionSettings(),
    getPiracyCatalogue(),
    getProtectionAlternatives('piracy'),
  ])
  setProtectionStatus(status)
  setProtectionEvents(events)
  setBlockedDomains(blocked)
  setProtectionFeeds(feeds)
  setProtectionSettings(settings)
  setPiracyCatalogue(catalogue)
  setVerifiedAlternatives(alternatives)
}

const handleProtectionFeedRefresh = async () => {
  setFeedsRefreshing(true)
  setProtectionActionError('')
  try {
    await refreshProtectionFeeds()
    await reloadProtectionData()
  } catch (error) {
    setProtectionActionError(apiErrorMessage(error, 'Threat-source refresh failed.'))
  } finally {
    setFeedsRefreshing(false)
  }
}

const handleGoogleDisclosure = async () => {
  setSettingsSaving(true)
  setProtectionActionError('')
  try {
    await updateProtectionSettings({ google_disclosure_acknowledged: true })
    setGoogleConsent(false)
    await reloadProtectionData()
  } catch (error) {
    setProtectionActionError(apiErrorMessage(error, 'Google Safe Browsing could not be enabled.'))
  } finally {
    setSettingsSaving(false)
  }
}

const handlePiracyBlockingToggle = async (enabled: boolean) => {
  setSettingsSaving(true)
  setProtectionActionError('')
  try {
    await updateProtectionSettings({ piracy_blocking_enabled: enabled })
    await reloadProtectionData()
  } catch (error) {
    setProtectionActionError(apiErrorMessage(error, 'Piracy blocking settings could not be updated.'))
  } finally {
    setSettingsSaving(false)
  }
}

const navigateTo = (name: string) => {
  if (name === 'SmartShield') {
    if (active !== 'SmartShield') setProtectionLoading(true)
    setProtectionError('')
  }
  setActive(name)
  setMenuOpen(false)
}

if (landingVisible) {
  return (
    <div className="landing-page">
      <div className="landing-grid" aria-hidden="true" />
      <header className="landing-nav">
        <button className="landing-brand" type="button" onClick={() => setLandingVisible(false)}>
          <span className="brand-shield"><ShieldCheck size={22} /></span>
          <span>
            <strong>TrustGuard</strong>
            <small>{t('welcomeTitle')}</small>
          </span>
        </button>
        <div className="landing-nav-actions">
          <span className={`landing-status ${backendStatus === 'Connected' ? 'is-live' : ''}`}>
            <span className="landing-status-dot" />
            {backendStatus === 'Connected' ? t('landingLive') : `${t('backendStatus')} ${translateStatus(language, backendStatus)}`}
          </span>
          <LanguageSelector language={language} onChange={setLanguage} className="landing-language" />
        </div>
      </header>

      <main className="landing-main">
        <section className="landing-hero">
          <div className="landing-copy">
            <p className="landing-eyebrow"><Activity size={15} /> {t('digitalProtection')}</p>
            <h1>
              {t('browseConfidence')}
            </h1>
            <p className="landing-lead">
              {t('landingDescription')}
            </p>
            <div className="landing-actions">
              <button className="landing-primary" type="button" onClick={() => setLandingVisible(false)}>
                {t('enterDashboard')} <span aria-hidden="true">→</span>
              </button>
              <button
                className="landing-secondary"
                type="button"
                onClick={() => {
                  setActive('SmartShield')
                  setLandingVisible(false)
                }}
              >
                <Shield size={18} /> {t('viewProtection')}
              </button>
            </div>
            <div className="landing-trust">
              <span><CheckCircle2 size={16} /> {t('localHeuristic')}</span>
              <span><CheckCircle2 size={16} /> {t('configuredThreatSources')}</span>
              <span><CheckCircle2 size={16} /> {t('transparentLimitations')}</span>
            </div>
          </div>

          <div className="landing-visual" aria-label={t('landingVisualAria')}>
            <div className="visual-radar">
              <div className="radar-ring radar-ring-one" />
              <div className="radar-ring radar-ring-two" />
              <div className="radar-ring radar-ring-three" />
              <div className="radar-sweep" />
              <div className="shield-core"><ShieldCheck size={58} /></div>
              <span className="radar-node radar-node-one" />
              <span className="radar-node radar-node-two" />
              <span className="radar-node radar-node-three" />
            </div>
            <div className="visual-status">
              <span className="visual-status-icon"><ShieldCheck size={18} /></span>
              <div>
                <small>{t('systemStatus')}</small>
                <strong>{translateStatus(language, protectionStatus?.protection_status || 'Monitoring')}</strong>
              </div>
              <span className="live-pill">{t('live')}</span>
            </div>
          </div>
        </section>

        <section className="landing-modules" aria-label={t('landingModulesAria')}>
          {[
            { name: 'BrowseSafe', detail: t('websiteUrlAnalysis'), icon: Globe, accent: 'green' },
            { name: 'DownloadGuard', detail: t('fileSecurityInspection'), icon: Download, accent: 'cyan' },
            { name: 'AIGuard', detail: t('suspiciousMessageAnalysis'), icon: Bot, accent: 'lime' },
            { name: 'SmartShield', detail: t('automaticBrowserProtection'), icon: Shield, accent: 'emerald' },
          ].map(({ name, detail, icon: Icon, accent }) => (
            <button
              key={name}
              type="button"
              className={`landing-module landing-module-${accent}`}
              onClick={() => {
                setActive(name)
                setLandingVisible(false)
              }}
            >
              <span className="module-icon"><Icon size={21} /></span>
              <span>
                <strong>{name}</strong>
                <small>{detail}</small>
              </span>
              <span className="module-arrow" aria-hidden="true">→</span>
            </button>
          ))}
        </section>
      </main>
    </div>
  )
}

const handleAIAnalysis = async () => {
  setAiLoading(true)
  setAiError('')

  try {
    const result = await analyzeMessage(messageText, messageCategory)
    setAiResult(result)
    const [latestStats, latestAnalyses] = await Promise.all([
      getDashboardStats(),
      getRecentAIAnalyses(),
    ])
    setStats(latestStats)
    setRecentAIAnalyses(latestAnalyses)
  } catch (error) {
    if (axios.isAxiosError<{ detail?: string }>(error)) {
      setAiError(translateText(language, error.response?.data.detail || t('messageAnalysisFailed')))
    } else {
      setAiError(t('messageAnalysisUnavailable'))
    }
  } finally {
    setAiLoading(false)
  }
}

const handleDownloadScan = async () => {
  if (!selectedFile) return
  setDownloadLoading(true)
  setDownloadError('')

  try {
    const result = await scanDownload(selectedFile)
    setDownloadResult(result)
    const [latestStats, latestScans] = await Promise.all([
      getDashboardStats(),
      getRecentDownloadScans(),
    ])
    setStats(latestStats)
    setRecentDownloads(latestScans)
  } catch (error) {
    if (axios.isAxiosError<{ detail?: string }>(error)) {
      setDownloadError(translateText(language, error.response?.data.detail || t('fileScanFailed')))
    } else {
      setDownloadError(t('fileScanUnavailable'))
    }
  } finally {
    setDownloadLoading(false)
  }
}

const loadBrowseRecommendations = async (result: BrowseCheckResponse) => {
  const riskNeedsGuidance = result.risk_level !== 'Low'
  let matchesReviewedRestriction = false
  setBrowseAlternatives([])
  setBrowseAlternativesStatus(riskNeedsGuidance ? 'loading' : 'hidden')

  try {
    const scannedDomain = new URL(result.submitted_url).hostname
    const catalogue = await getPiracyCatalogue()
    matchesReviewedRestriction = hasCurrentReviewedPiracyEntry(scannedDomain, catalogue)
    if (matchesReviewedRestriction) {
      setBrowseAlternativesStatus('loading')
      const alternatives = (await getProtectionAlternatives('piracy'))
        .filter((alternative) => alternative.category === 'piracy' && Boolean(getVerifiedAlternativeUrl(alternative)))
      setBrowseAlternatives(alternatives)
      setBrowseAlternativesStatus(alternatives.length > 0 ? 'available' : 'none')
      return
    }

    setBrowseAlternativesStatus(riskNeedsGuidance ? 'none' : 'hidden')
  } catch (error) {
    console.error('Unable to load verified website alternatives:', error)
    setBrowseAlternativesStatus(riskNeedsGuidance || matchesReviewedRestriction ? 'error' : 'hidden')
  }
}

const handleWebsiteCheck = async () => {
  setBrowseLoading(true)
  setBrowseError('')
  setBrowseAlternatives([])
  setBrowseAlternativesStatus('hidden')

  try {
    const result = await checkWebsite(websiteUrl)
    setBrowseResult(result)
    const [latestStats, latestScans] = await Promise.all([
      getDashboardStats(),
      getRecentWebsiteScans(),
      loadBrowseRecommendations(result),
    ])
    setStats(latestStats)
    setRecentScans(latestScans)
  } catch (error) {
    if (axios.isAxiosError<{ detail?: string }>(error)) {
      setBrowseError(translateText(language, error.response?.data.detail || t('websiteCheckFailed')))
    } else {
      setBrowseError(t('websiteCheckUnavailable'))
    }
  } finally {
    setBrowseLoading(false)
  }
}

  return (
    <div className="app-shell">
      {menuOpen && (
        <button
          type="button"
          className="mobile-sidebar-backdrop"
          aria-label={t('closeNavigation')}
          onClick={() => setMenuOpen(false)}
        />
      )}
      <aside className={`app-sidebar ${menuOpen ? 'is-open' : ''}`}>
        <button className="sidebar-brand" type="button" onClick={() => navigateTo('Dashboard')}>
          <span className="sidebar-brand-mark"><ShieldCheck size={24} /></span>
          <span>
            <strong>TrustGuard</strong>
            <small>{t('welcomeTitle')}</small>
          </span>
        </button>

        <p className="sidebar-label">{t('securityWorkspace')}</p>

        <nav className="sidebar-nav" aria-label={t('primaryNavigation')}>
          {navigation.map(({ name, label, icon: Icon }) => (
            <button
              key={name}
              onClick={() => navigateTo(name)}
              className={`sidebar-nav-item ${active === name ? 'is-active' : ''}`}
              type="button"
            >
              <Icon size={19} />
              <span>{t(label)}</span>
              {active === name && <span className="sidebar-active-dot" />}
            </button>
          ))}
        </nav>

        <div className="sidebar-protection">
          <div className="sidebar-protection-head">
            <span><ShieldCheck size={19} /></span>
            <div>
              <small>{t('protectionService')}</small>
              <strong>{translateStatus(language, protectionStatus?.protection_status || 'Unavailable')}</strong>
            </div>
          </div>
          <div className="sidebar-backend">
            <span className={`health-dot ${backendStatus === 'Connected' ? 'is-healthy' : backendStatus === 'Disconnected' ? 'is-down' : ''}`} />
            {t('backend')}: {translateStatus(language, backendStatus)}
          </div>
        </div>
      </aside>

      <main className="app-main">
        <header className="app-header">
          <div className="app-header-title">
            <button className="mobile-menu-button" type="button" aria-label={t('openNavigation')} onClick={() => setMenuOpen(!menuOpen)}>
              <Menu />
            </button>
            <div>
              <p>{t('trustGuardWorkspace')}</p>
              <h2>{t(navigation.find((item) => item.name === active)?.label || 'dashboard')}</h2>
            </div>
          </div>

          <div className="app-header-actions">
            <LanguageSelector language={language} onChange={setLanguage} className="app-language-select" />
            <button className="header-icon-button" type="button" aria-label={t('notifications')}>
              <Bell size={20} />
            </button>
          </div>
        </header>

        {active === 'Settings' ? (
          <SafeAlternativeManagement language={language} />
        ) : active === 'BrowseSafe' ? (
          <div className="module-page browse-module">
            <section className="module-hero">
              <div className="module-hero-icon"><Globe size={25} /></div>
              <div>
                <p className="module-eyebrow">{t('websiteUrlAnalysisShort')}</p>
                <h3>{t('websiteSecurityCheck')}</h3>
                <p>{t('analyzeHttpUrl')}</p>
              </div>
            </section>

            <section className="module-panel scanner-panel">
              <div className="module-panel-head">
                <div>
                  <p className="module-panel-kicker">{t('browseSafeScanner')}</p>
                  <h3>{t('enterWebsiteAddress')}</h3>
                </div>
                <span className="module-method">{t('localAnalysis')}</span>
              </div>
              <div className="url-scanner">
                <label htmlFor="browse-url">{t('websiteUrl')}</label>
                <div className="url-scanner-row">
                  <div className="url-input-wrap">
                    <Globe size={18} />
                    <input
                      id="browse-url"
                      value={websiteUrl}
                      onChange={(event) => setWebsiteUrl(event.target.value)}
                      onKeyDown={(event) => {
                        if (event.key === 'Enter') void handleWebsiteCheck()
                      }}
                      placeholder={t('urlPlaceholder')}
                      autoComplete="url"
                    />
                  </div>
                  <button
                    type="button"
                    onClick={() => void handleWebsiteCheck()}
                    disabled={browseLoading || !websiteUrl.trim()}
                    className="module-primary-button"
                  >
                    {browseLoading ? <><span className="button-spinner" /> {t('scanning')}</> : <><ShieldCheck size={18} /> {t('scanWebsite')}</>}
                  </button>
                </div>
              </div>

              {browseLoading && (
                <div className="module-loading" role="status">
                  <span className="loading-pulse" />
                  <div><strong>{t('analyzingSubmittedUrl')}</strong><p>{t('applyingHeuristicChecks')}</p></div>
                </div>
              )}

              {browseError && (
                <div className="module-message is-error" role="alert">
                  <AlertTriangle size={18} />
                  <div><strong>{t('scanUnavailable')}</strong><p>{browseError}</p></div>
                </div>
              )}

              {browseResult && (
                <div className={`scan-result risk-${browseResult.risk_level.toLowerCase()}`}>
                  <div className="scan-result-head">
                    <div>
                      <p>{t('submittedUrl')}</p>
                      <strong>{browseResult.submitted_url}</strong>
                    </div>
                    <div className="risk-score">
                      <span>{t('riskScore')}</span>
                      <strong>{browseResult.risk_score}<small>/100</small></strong>
                    </div>
                  </div>
                  <div className="scan-result-risk">
                    <span className="risk-label">{t('riskLevel')}</span>
                    <strong>{translateRisk(language, browseResult.risk_level)}</strong>
                  </div>
                  <div className="scan-reasons">
                    <h4>{t('analysisExplanation')}</h4>
                    {browseResult.reasons.length > 0 ? (
                      <ul>
                        {browseResult.reasons.map((reason) => (
                          <li key={reason}><CheckCircle2 size={15} /><span>{translateText(language, reason)}</span></li>
                        ))}
                      </ul>
                    ) : (
                      <p>{t('noDetailedReason')}</p>
                    )}
                  </div>
                  <div className="scan-limitations">
                    <strong>{t('scanLimitations')}</strong>
                    <p>{translateText(language, browseResult.scan_method)}. {browseResult.limitations.map((limitation) => translateText(language, limitation)).join(' ')}</p>
                  </div>
                  {browseAlternativesStatus !== 'hidden' && (
                    <VerifiedAlternativeRecommendations
                      language={language}
                      alternatives={browseAlternatives}
                      status={browseAlternativesStatus}
                    />
                  )}
                </div>
              )}
            </section>

            <section className="module-panel history-panel">
              <div className="module-panel-head">
                <div>
                  <p className="module-panel-kicker">{t('scanHistoryTitle')}</p>
                  <h3>{t('recentWebsiteScans')}</h3>
                </div>
                <History size={18} />
              </div>
              {recentScans.length === 0 ? (
                <p className="module-empty">{t('noWebsiteScans')}</p>
              ) : (
                <div className="module-history-list">
                  {recentScans.map((scan) => (
                    <article className="module-history-row" key={scan.id}>
                      <span className={`history-risk history-risk-${scan.risk_level.toLowerCase()}`} />
                      <div className="history-main">
                        <strong>{scan.url}</strong>
                        {scan.detected_reason && <p>{translateText(language, scan.detected_reason)}</p>}
                      </div>
                      <div className="history-meta">
                        <span>{translateRisk(language, scan.risk_level)}</span>
                        <time>{new Date(scan.created_at).toLocaleString(localeCodes[language])}</time>
                      </div>
                    </article>
                  ))}
                </div>
              )}
            </section>
          </div>
        ) : active === 'DownloadGuard' ? (
          <div className="module-page download-module">
            <section className="module-hero">
              <div className="module-hero-icon"><Download size={25} /></div>
              <div>
                <p className="module-eyebrow">{t('staticFileInspection')}</p>
                <h3>{t('fileSecurityScan')}</h3>
                <p>{t('filesAnalyzedLocally')}</p>
              </div>
            </section>

            <section className="module-panel download-drop-panel">
              <div className="module-panel-head">
                <div>
                  <p className="module-panel-kicker">{t('downloadGuardScanner')}</p>
                  <h3>{t('selectOrDropFile')}</h3>
                </div>
                <span className="module-method">{t('staticOnly')}</span>
              </div>
              <div
                className="download-dropzone"
                onDragOver={(event) => event.preventDefault()}
                onDrop={(event) => {
                  event.preventDefault()
                  setSelectedFile(event.dataTransfer.files[0] || null)
                  setDownloadResult(null)
                  setDownloadError('')
                }}
              >
                <span className="dropzone-icon"><Download size={28} /></span>
                <div>
                  <strong>{t('dropFileHere')}</strong>
                  <p>{t('orChooseFile')}</p>
                </div>
                <input
                  id="download-file-input"
                  type="file"
                  className="hidden"
                  onChange={(event) => {
                    setSelectedFile(event.target.files?.[0] || null)
                    setDownloadResult(null)
                    setDownloadError('')
                  }}
                />
                <label htmlFor="download-file-input" className="dropzone-button">{t('browseFiles')}</label>
              </div>

              {selectedFile && (
                <div className="selected-file-card">
                  <span className="selected-file-icon"><Download size={18} /></span>
                  <div className="selected-file-main">
                    <strong>{selectedFile.name}</strong>
                    <p>{selectedFile.size.toLocaleString(localeCodes[language])} bytes · {selectedFile.type || t('typeUnavailable')}</p>
                  </div>
                  <button
                    type="button"
                    onClick={() => void handleDownloadScan()}
                    disabled={downloadLoading}
                    className="module-primary-button"
                  >
                    {downloadLoading ? <><span className="button-spinner" /> {t('scanning')}</> : t('scanFile')}
                  </button>
                </div>
              )}

              {downloadLoading && (
                <div className="module-loading" role="status">
                  <span className="loading-pulse" />
                  <div><strong>{t('inspectingSelectedFile')}</strong><p>{t('calculatingFileMetadata')}</p></div>
                </div>
              )}

              {downloadError && (
                <div className="module-message is-error" role="alert">
                  <AlertTriangle size={18} />
                  <div><strong>{t('scanUnavailable')}</strong><p>{downloadError}</p></div>
                </div>
              )}

              {downloadResult && (
                <div className={`scan-result risk-${downloadResult.risk_level.toLowerCase()}`}>
                  <div className="scan-result-head">
                    <div>
                      <p>{t('selectedFile')}</p>
                      <strong>{downloadResult.filename}</strong>
                    </div>
                    <div className="risk-score">
                      <span>{t('riskScore')}</span>
                      <strong>{downloadResult.risk_score}<small>/100</small></strong>
                    </div>
                  </div>
                  <div className="file-detail-grid">
                    <div><span>{t('fileType')}</span><strong>{downloadResult.file_type}</strong></div>
                    <div><span>{t('fileSize')}</span><strong>{downloadResult.file_size.toLocaleString(localeCodes[language])} bytes</strong></div>
                  </div>
                  <div className="scan-result-risk">
                    <span className="risk-label">{t('riskLevel')}</span>
                    <strong>{translateRisk(language, downloadResult.risk_level)}</strong>
                  </div>
                  <div className="sha256-block">
                    <span>SHA-256</span>
                    <strong>{downloadResult.sha256}</strong>
                  </div>
                  <div className="scan-reasons">
                    <h4>{t('riskExplanation')}</h4>
                    {downloadResult.reasons.length > 0 ? (
                      <ul>
                        {downloadResult.reasons.map((reason) => (
                          <li key={reason}><CheckCircle2 size={15} /><span>{translateText(language, reason)}</span></li>
                        ))}
                      </ul>
                    ) : (
                      <p>{t('noDetailedReason')}</p>
                    )}
                  </div>
                  <div className="scan-limitations">
                    <strong>{t('scanLimitations')}</strong>
                    <p>{translateText(language, downloadResult.scan_method)}. {downloadResult.limitations.map((limitation) => translateText(language, limitation)).join(' ')}</p>
                  </div>
                </div>
              )}
            </section>

            <section className="module-panel history-panel">
              <div className="module-panel-head">
                <div>
                  <p className="module-panel-kicker">{t('scanHistoryTitle')}</p>
                  <h3>{t('recentDownloadScans')}</h3>
                </div>
                <History size={18} />
              </div>
              {recentDownloads.length === 0 ? (
                <p className="module-empty">{t('noDownloadScans')}</p>
              ) : (
                <div className="module-history-list">
                  {recentDownloads.map((scan) => (
                    <article className="module-history-row download-history-row" key={scan.id}>
                      <span className={`history-risk history-risk-${scan.risk_level.toLowerCase()}`} />
                      <div className="history-main">
                        <strong>{scan.filename}</strong>
                        <p>{scan.file_type} · {scan.file_size.toLocaleString(localeCodes[language])} bytes</p>
                        {scan.sha256 && <p className="history-hash">SHA-256: {scan.sha256}</p>}
                        {scan.detected_reason && <p>{translateText(language, scan.detected_reason)}</p>}
                      </div>
                      <div className="history-meta">
                        <span>{translateRisk(language, scan.risk_level)}</span>
                        <time>{new Date(scan.created_at).toLocaleString(localeCodes[language])}</time>
                      </div>
                    </article>
                  ))}
                </div>
              )}
            </section>
          </div>
        ) : active === 'AIGuard' ? (
          <div className="module-page ai-module">
            <section className="module-hero">
              <div className="module-hero-icon"><Bot size={25} /></div>
              <div>
                <p className="module-eyebrow">{t('ruleBasedTextAnalysis')}</p>
                <h3>{t('suspiciousMessageAnalysis')}</h3>
                <p>{t('aiModuleDescription')}</p>
              </div>
            </section>

            <section className="module-panel ai-editor-panel">
              <div className="module-panel-head">
                <div>
                  <p className="module-panel-kicker">{t('aiGuard')} analyzer</p>
                  <h3>{t('pasteSuspiciousMessage')}</h3>
                </div>
                <div className="ai-category-control">
                  <label htmlFor="message-category">{t('category')}</label>
                  <select
                    id="message-category"
                    value={messageCategory}
                    onChange={(event) => setMessageCategory(event.target.value)}
                  >
                    <option value="SMS">SMS</option>
                    <option value="WhatsApp">WhatsApp</option>
                    <option value="Email">Email</option>
                    <option value="Other">{t('other')}</option>
                  </select>
                </div>
              </div>
              <div className="ai-textarea-wrap">
                <textarea
                  value={messageText}
                  onChange={(event) => setMessageText(event.target.value.slice(0, 5000))}
                  placeholder={t('suspiciousMessagePlaceholder')}
                  rows={9}
                />
                <div className="ai-editor-footer">
                  <span>{messageText.length}/5000 {t('characters')}</span>
                  <button
                    type="button"
                    onClick={() => void handleAIAnalysis()}
                    disabled={aiLoading || !messageText.trim()}
                    className="module-primary-button"
                  >
                    {aiLoading ? <><span className="button-spinner" /> {t('analyzing')}</> : <><Bot size={18} /> {t('analyzeMessage')}</>}
                  </button>
                </div>
              </div>

              {aiLoading && (
                <div className="module-loading" role="status">
                  <span className="loading-pulse" />
                  <div><strong>{t('analyzingMessagePatterns')}</strong><p>{t('applyingLocalIndicators')}</p></div>
                </div>
              )}

              {aiError && (
                <div className="module-message is-error" role="alert">
                  <AlertTriangle size={18} />
                  <div><strong>{t('analysisUnavailable')}</strong><p>{aiError}</p></div>
                </div>
              )}

              {aiResult && (
                <div className={`scan-result risk-${aiResult.risk_level.toLowerCase()}`}>
                  <div className="scan-result-head">
                    <div>
                      <p>{t('messageCategory')}</p>
                      <strong>{aiResult.category}</strong>
                    </div>
                    <div className="risk-score">
                      <span>{t('riskScore')}</span>
                      <strong>{aiResult.risk_score}<small>/100</small></strong>
                    </div>
                  </div>
                  <div className="scan-result-risk">
                    <span className="risk-label">{t('riskLevel')}</span>
                    <strong>{translateRisk(language, aiResult.risk_level)}</strong>
                  </div>
                  <div className="ai-analysis-grid">
                    <div className="scan-reasons">
                      <h4>{t('detectedWarningSigns')}</h4>
                      {aiResult.warning_indicators.length > 0 ? (
                        <ul>
                          {aiResult.warning_indicators.map((indicator) => (
                            <li key={indicator}><AlertTriangle size={15} /><span>{translateText(language, indicator)}</span></li>
                          ))}
                        </ul>
                      ) : (
                        <p>{t('noWarningIndicators')}</p>
                      )}
                    </div>
                    <div className="scan-reasons ai-safety-actions">
                      <h4>{t('recommendedSafetyActions')}</h4>
                      {aiResult.recommended_actions.length > 0 ? (
                        <ul>
                          {aiResult.recommended_actions.map((action) => (
                            <li key={action}><CheckCircle2 size={15} /><span>{translateText(language, action)}</span></li>
                          ))}
                        </ul>
                      ) : (
                        <p>{t('noRecommendedActions')}</p>
                      )}
                    </div>
                  </div>
                  <div className="scan-limitations">
                    <strong>{t('analysisExplanation')}</strong>
                    <p>{translateText(language, aiResult.explanation)}</p>
                  </div>
                  <div className="scan-limitations">
                    <strong>{t('analysisLimitations')}</strong>
                    <p>{translateText(language, aiResult.analysis_method)}. {aiResult.limitations.map((limitation) => translateText(language, limitation)).join(' ')}</p>
                  </div>
                </div>
              )}
            </section>

            <section className="module-panel history-panel">
              <div className="module-panel-head">
                <div>
                  <p className="module-panel-kicker">{t('analysisHistory')}</p>
                  <h3>{t('recentAiAnalyses')}</h3>
                </div>
                <History size={18} />
              </div>
              {recentAIAnalyses.length === 0 ? (
                <p className="module-empty">{t('noMessageAnalyses')}</p>
              ) : (
                <div className="module-history-list">
                  {recentAIAnalyses.map((analysis) => (
                    <article className="module-history-row" key={analysis.id}>
                      <span className={`history-risk history-risk-${analysis.risk_level.toLowerCase()}`} />
                      <div className="history-main">
                        <strong>{analysis.category} · {analysis.text_length} characters</strong>
                        <p>{translateText(language, analysis.warning_indicators)}</p>
                      </div>
                      <div className="history-meta">
                        <span>{translateRisk(language, analysis.risk_level)} · {analysis.risk_score}/100</span>
                        <time>{new Date(analysis.created_at).toLocaleString(localeCodes[language])}</time>
                      </div>
                    </article>
                  ))}
                </div>
              )}
            </section>
          </div>
        ) : active === 'SmartShield' ? (
          <div className="module-page shield-module">
            <section className="module-hero">
              <div className="module-hero-icon"><Shield size={25} /></div>
              <div>
                <p className="module-eyebrow">{t('automaticBrowserProtection')}</p>
                <h3>{t('smartShieldProtectionCenter')}</h3>
                <p>{t('reviewProtection')}</p>
              </div>
            </section>

            {protectionError && (
              <div className="module-message is-error" role="alert">
                <AlertTriangle size={18} />
                <div><strong>{t('protectionDataUnavailable')}</strong><p>{translateText(language, protectionError)}</p></div>
              </div>
            )}
            {protectionActionError && (
              <div className="module-message is-warning" role="alert">
                <AlertTriangle size={18} />
                <div><strong>{t('protectionActionNeedsAttention')}</strong><p>{translateText(language, protectionActionError)}</p></div>
              </div>
            )}

            {import.meta.env.DEV && (
              <section className="module-panel">
                <div className="shield-section-head">
                  <div>
                    <p className="module-panel-kicker">{t('safeProtectionDemo')}</p>
                    <h3>{t('demoTestTitle')}</h3>
                  </div>
                  <button
                    type="button"
                    className="shield-refresh-button"
                    aria-expanded={protectionDemoVisible}
                    onClick={() => setProtectionDemoVisible((visible) => !visible)}
                  >
                    {protectionDemoVisible ? t('hideProtectionDemo') : t('runProtectionDemo')}
                  </button>
                </div>
                <form className="url-scanner" onSubmit={submitSaferAlternativeDemo}>
                  <label htmlFor="safer-demo-url">{t('demoWebsiteUrl')}</label>
                  <div className="url-input-wrap">
                    <Globe size={18} />
                    <input
                      id="safer-demo-url"
                      type="text"
                      value={demoWebsiteUrl}
                      onChange={(event) => {
                        setDemoWebsiteUrl(event.target.value)
                        setDemoInputError('')
                        setDemoRecommendation(null)
                      }}
                      placeholder={t('urlPlaceholder')}
                      autoComplete="url"
                      required
                    />
                  </div>
                  <div className="ai-category-control">
                    <label htmlFor="safer-demo-category">{t('demoCategory')}</label>
                    <select
                      id="safer-demo-category"
                      value={demoCategory}
                      onChange={(event) => {
                        const category = event.target.value
                        if (!isSaferAlternativeDemoCategory(category)) return
                        setDemoCategory(category)
                        setDemoRecommendation(null)
                      }}
                    >
                      <option value="education">{t('demoEducation')}</option>
                      <option value="shopping">{t('demoShopping')}</option>
                      <option value="news">{t('demoNews')}</option>
                      <option value="generalInformation">{t('demoGeneralInformation')}</option>
                    </select>
                  </div>
                  <button type="submit" className="module-primary-button">
                    {t('findSaferAlternative')}
                  </button>
                </form>
                {demoInputError && <p className="module-message is-warning" role="alert">{demoInputError}</p>}
                {demoRecommendation && (
                  <section
                    className="verified-alternatives"
                    aria-label={t('simulatedDemonstration')}
                    role="status"
                  >
                    <div className="verified-alternatives-heading">
                      <h4>{t('simulatedDemonstration')}</h4>
                    </div>
                    <p><strong>{t('demoEnteredUrl')}:</strong> {demoRecommendation.websiteUrl}</p>
                    <p><strong>{t('demoCategory')}:</strong> {t(saferAlternativeDemoCategoryLabels[demoRecommendation.category])}</p>
                    <p>
                      <strong>{t('demoSuggestedDestination')}:</strong>{' '}
                      <a
                        href={saferAlternativeDemoDestinations[demoRecommendation.category]}
                        target="_blank"
                        rel="noopener noreferrer"
                      >
                        {saferAlternativeDemoDestinations[demoRecommendation.category]}
                      </a>
                    </p>
                    <p>{t('demoRecommendationDisclaimer')}</p>
                  </section>
                )}
                {protectionDemoVisible && (
                  <div className="shield-warning-list">
                    <article>
                      <div className="shield-warning-severity is-confirmed" />
                      <div className="shield-warning-main">
                        <div>
                          <strong>demo-unsafe.invalid</strong>
                          <span>{t('demoTestLabel')}</span>
                        </div>
                        <p>{t('demoTestEvent')}</p>
                        <p>{t('demoTestNoLiveAction')}</p>
                        <section className="verified-alternatives" aria-label={t('demoTestRecommendation')}>
                          <h4>{t('demoTestRecommendation')}</h4>
                          <p>https://demo-alternative.invalid</p>
                          <p>{t('demoTestAlternativeNote')}</p>
                        </section>
                      </div>
                    </article>
                  </div>
                )}
              </section>
            )}

            <section className="module-panel shield-overview">
              <div className="shield-section-head">
                <div>
                  <p className="module-panel-kicker">{t('liveProtection')}</p>
                  <h3>{t('protectionOverview')}</h3>
                </div>
                <button
                  type="button"
                  onClick={() => void handleProtectionFeedRefresh()}
                  disabled={feedsRefreshing || protectionLoading}
                  className="shield-refresh-button"
                >
                  {feedsRefreshing ? <><span className="button-spinner" /> {t('refreshing')}</> : <><Activity size={15} /> {t('refreshOpenPhish')}</>}
                </button>
              </div>

              {protectionLoading ? (
                <div className="module-loading" role="status">
                  <span className="loading-pulse" />
                  <div><strong>{t('loadingProtection')}</strong><p>{t('readingExtensionStatus')}</p></div>
                </div>
              ) : (
                <div className="shield-status-grid">
                  <article className="shield-status-card">
                    <span className="shield-status-icon"><ShieldCheck size={20} /></span>
                    <div>
                      <p>{t('protectionService')}</p>
                      <strong>{translateStatus(language, backendStatus === 'Connected' ? protectionStatus?.protection_status || 'Unavailable' : 'Unavailable')}</strong>
                    </div>
                  </article>
                  <article className="shield-status-card">
                    <span className="shield-status-icon"><Activity size={20} /></span>
                    <div>
                      <p>{t('backgroundMonitoring')}</p>
                      <strong>{translateStatus(language, backendStatus === 'Connected' ? protectionStatus?.background_monitoring_status || 'Unavailable' : 'Unavailable')}</strong>
                    </div>
                  </article>
                </div>
              )}
            </section>

            <section className="module-panel shield-sync">
              <div className="shield-section-head">
                <div>
                  <p className="module-panel-kicker">{t('chromeExactHostRules')}</p>
                  <h3>{t('blockRuleSynchronization')}</h3>
                </div>
              </div>
              {protectionLoading ? (
                <p className="module-empty">{t('unavailable')}</p>
              ) : (
                <div className="shield-sync-grid">
                  <article>
                    <span>{t('synchronizationStatus')}</span>
                    <strong>{translateStatus(language, backendStatus === 'Connected' ? protectionStatus?.rule_sync_status || 'Unavailable' : 'Unavailable')}</strong>
                  </article>
                  <article>
                    <span>{t('lastSuccessfulSourceCheck')}</span>
                    <strong>{backendStatus === 'Connected' && protectionStatus?.last_feed_update ? new Date(protectionStatus.last_feed_update).toLocaleString(localeCodes[language]) : t('noSuccessfulUpdate')}</strong>
                  </article>
                  <article>
                    <span>{t('latestExtensionHeartbeat')}</span>
                    <strong>{backendStatus === 'Connected' && protectionStatus?.extension_last_seen_at ? new Date(protectionStatus.extension_last_seen_at).toLocaleString(localeCodes[language]) : t('unavailable')}</strong>
                  </article>
                </div>
              )}
            </section>

            <section className="module-panel shield-feeds">
              <div className="shield-section-head">
                <div>
                  <p className="module-panel-kicker">{t('providerVerification')}</p>
                  <h3>{t('threatIntelligenceFeeds')}</h3>
                </div>
                <span className="shield-update-copy">
                  {protectionStatus?.last_feed_update
                    ? `${t('lastUpdate')} ${new Date(protectionStatus.last_feed_update).toLocaleString(localeCodes[language])}`
                    : t('noSuccessfulUpdate')}
                </span>
              </div>
              {protectionFeeds.length === 0 ? (
                <p className="module-empty">{t('sourceStatusUnavailable')}</p>
              ) : (
                <div className="shield-feed-grid">
                  {protectionFeeds.map((source) => (
                    <article className="shield-feed-card" key={source.source}>
                      <div className="shield-feed-card-head">
                        <span className={`health-dot ${source.status === 'available' ? 'is-healthy' : source.status === 'error' || source.status === 'stale' ? 'is-down' : ''}`} />
                        <strong>{source.source}</strong>
                      </div>
                      <div className="shield-feed-details">
                        <div><span>{t('availability')}</span><strong>{translateStatus(language, source.status)}</strong></div>
                        <div><span>{t('configuration')}</span><strong>{source.enabled ? t('configuredAndEnabled') : t('notEnabled')}</strong></div>
                        <div><span>{t('noSuccessfulCheck')}</span><strong>{source.last_success_at ? new Date(source.last_success_at).toLocaleString(localeCodes[language]) : t('noSuccessfulCheck')}</strong></div>
                      </div>
                      {source.last_error && <p className="shield-feed-error">{translateText(language, source.last_error)}</p>}
                    </article>
                  ))}
                </div>
              )}
            </section>

            {protectionFeeds.some((source) => source.status === 'awaiting_user_disclosure') && (
              <section className="module-panel shield-disclosure-panel">
                <div className="shield-section-head">
                  <div>
                    <p className="module-panel-kicker">{t('googleConsent')}</p>
                    <h3>{t('safeBrowsingDisclosure')}</h3>
                  </div>
                </div>
                <p className="shield-body-copy">
                  {t('googleDataDisclosure')}
                </p>
                <p className="shield-body-copy">
                  <a href="https://developers.google.com/safe-browsing/v4/advisory" target="_blank" rel="noreferrer">
                    {t('googleAdvisory')}
                  </a>
                </p>
                <label className="shield-consent">
                  <input
                    type="checkbox"
                    checked={googleConsent}
                    onChange={(event) => setGoogleConsent(event.target.checked)}
                  />
                  <span>{t('googleConsentCheckbox')}</span>
                </label>
                <button
                  type="button"
                  onClick={() => void handleGoogleDisclosure()}
                  disabled={!googleConsent || settingsSaving}
                  className="shield-action-button"
                >
                  {settingsSaving ? t('saving') : t('acknowledgeEnableLookups')}
                </button>
              </section>
            )}

            <section className="shield-secondary-grid">
              <article className="module-panel shield-host-rules">
                <div className="shield-section-head">
                  <div>
                    <p className="module-panel-kicker">{t('activeProtection')}</p>
                    <h3>{t('confirmedHostRules')}</h3>
                  </div>
                  <strong className="shield-count">
                    {backendStatus === 'Connected' && protectionStatus ? protectionStatus.blocked_domains_count                     : t('unavailable')}
                  </strong>
                </div>
                {backendStatus !== 'Connected' ? (
                  <p className="module-empty">{t('unavailableUntilBackend')}</p>
                ) : blockedDomains.length === 0 ? (
                  <p className="module-empty">{t('noApprovedRules')}</p>
                ) : (
                  <div className="shield-rule-list">
                    {blockedDomains.map((entry) => (
                      <article key={`${entry.domain}-${entry.source}`}>
                        <div><strong>{entry.domain}</strong><span>{entry.threat_category}</span></div>
                        <p>{entry.source}</p>
                        <p>{t('verified')} {new Date(entry.verified_at).toLocaleString(localeCodes[language])} · {t('expires')} {new Date(entry.expires_at).toLocaleString(localeCodes[language])}</p>
                      </article>
                    ))}
                  </div>
                )}
              </article>

              <article className="module-panel shield-warnings">
                <div className="shield-section-head">
                  <div>
                    <p className="module-panel-kicker">{t('recordedHistory')}</p>
                    <h3>{t('recentWarnings')}</h3>
                  </div>
                </div>
                {backendStatus !== 'Connected' ? (
                  <p className="module-empty">{t('unavailableUntilBackend')}</p>
                ) : protectionEvents.length === 0 ? (
                  <p className="module-empty">{t('noProtectionWarnings')}</p>
                ) : (
                  <div className="shield-warning-list">
                    {protectionEvents.map((event) => (
                      <article key={event.id}>
                        <div className={`shield-warning-severity ${
                          event.assessment_decision === 'CONFIRMED_MALICIOUS' || event.assessment_decision === 'CONFIRMED_PIRACY'
                            ? 'is-confirmed'
                            : event.assessment_decision === 'UNCERTAIN'
                              ? 'is-warning'
                              : 'is-unavailable'
                        }`} />
                        <div className="shield-warning-main">
                          <div><strong>{event.domain}</strong><span>{translateStatus(language, event.assessment_decision)}</span></div>
                          <p>{translateText(language, event.explanation)}</p>
                          <p>{event.evidence_source || t('noSource')} · {translateStatus(language, event.blocking_action)}</p>
                          <time>{new Date(event.created_at).toLocaleString(localeCodes[language])}</time>
                          {event.evidence_source === 'Google Safe Browsing' && (
                            <a href="https://developers.google.com/safe-browsing/v4/advisory" target="_blank" rel="noreferrer">
                              {t('googleAdvisory')}
                            </a>
                          )}
                          {event.threat_category === 'PIRACY'
                            && (event.assessment_decision === 'CONFIRMED_PIRACY' || event.assessment_decision === 'UNCERTAIN')
                            && hasCurrentReviewedPiracyEntry(event.domain, piracyCatalogue) && (
                              <VerifiedAlternativeRecommendations
                                language={language}
                                alternatives={verifiedAlternatives.filter(
                                  (alternative) => alternative.category === 'piracy' && Boolean(getVerifiedAlternativeUrl(alternative)),
                                )}
                                status={protectionLoading ? 'loading' : verifiedAlternatives.length > 0 ? 'available' : 'none'}
                              />
                            )}
                          {event.assessment_decision === 'CONFIRMED_MALICIOUS' && (
                            <VerifiedAlternativeRecommendations
                              language={language}
                              alternatives={[]}
                              status="none"
                            />
                          )}
                        </div>
                      </article>
                    ))}
                  </div>
                )}
              </article>
            </section>

            <section className="module-panel shield-policy">
              <div className="shield-section-head">
                <div>
                  <p className="module-panel-kicker">{t('existingControls')}</p>
                  <h3>{t('piracyPolicyCatalogue')}</h3>
                </div>
                <span className={`shield-policy-status ${protectionSettings?.piracy_blocking_enabled ? 'is-active' : ''}`}>
                  {protectionSettings ? `${t('piracyBlocking')}: ${protectionSettings.piracy_blocking_enabled ? t('active') : t('inactive')}` : t('unavailable')}
                </span>
              </div>
              <p className="shield-body-copy">
                {t('piracyPolicyExplanation')}
              </p>
              {protectionSettings?.piracy_blocking_available && (
                <label className="shield-consent">
                  <input
                    type="checkbox"
                    checked={protectionSettings.piracy_blocking_enabled}
                    disabled={settingsSaving}
                    onChange={(event) => void handlePiracyBlockingToggle(event.target.checked)}
                  />
                  <span>{t('enableReviewedPiracyBlocking')}</span>
                </label>
              )}
              {piracyCatalogue.length === 0 ? (
                <p className="module-empty">{t('noPiracyEntries')}</p>
              ) : (
                <div className="shield-catalogue">
                  {piracyCatalogue.map((entry) => (
                    <article key={entry.id}>
                      <strong>{entry.domain}</strong>
                      <p>{entry.evidence}</p>
                      <a href={entry.source_url} target="_blank" rel="noreferrer">
                        {entry.source_name} · {t('reviewed')} {new Date(entry.reviewed_at).toLocaleDateString(localeCodes[language])}
                      </a>
                    </article>
                  ))}
                </div>
              )}
            </section>

            <section className="module-panel shield-limitations">
              <div className="shield-section-head">
                <div>
                  <p className="module-panel-kicker">{t('honestCoverage')}</p>
                  <h3>{t('protectionLimitations')}</h3>
                </div>
              </div>
              <ul className="shield-limitations-list">
                {(protectionStatus?.limitations || [
                  'Threat-source coverage is incomplete and may produce false positives or false negatives.',
                  'Unknown or unavailable results are not classified as safe.',
                  'Navigation assessments happen after a page commits; previously synchronized rules are required for pre-request blocking.',
                  'The extension does not inspect page contents, passwords, forms, cookies, or full URLs.',
                ]).map((limitation) => <li key={limitation}><CheckCircle2 size={15} /><span>{translateText(language, limitation)}</span></li>)}
              </ul>
              <p className="shield-disclaimer">{t('academicDisclaimer')}</p>
            </section>
          </div>
        ) : (
          <div className="dashboard-page">
            <section className="dashboard-welcome">
              <div>
                <p className="dashboard-eyebrow">{t('digitalSafetyOverview')}</p>
                <h3>{t('welcomeTitle')}</h3>
                <p>{t('monitorScans')}</p>
              </div>
              <div className={`dashboard-protection-badge ${backendStatus === 'Connected' ? 'is-live' : ''}`}>
                <span><ShieldCheck size={20} /></span>
                <div>
                  <small>{t('protectionService')}</small>
                  <strong>{translateStatus(language, protectionStatus?.protection_status || 'Unavailable')}</strong>
                </div>
              </div>
            </section>

            <section className="dashboard-stat-grid" aria-label={t('statisticsAria')}>
              {[
                { title: t('websitesChecked'), value: statsLoaded ? stats.websites_checked : '—', icon: Globe, tone: 'green' },
                { title: t('downloadsScanned'), value: statsLoaded ? stats.downloads_scanned : '—', icon: Download, tone: 'cyan' },
                { title: t('aiAnalyses'), value: statsLoaded ? stats.ai_analyses : '—', icon: Bot, tone: 'lime' },
                { title: t('protectionStatus'), value: protectionStatus?.protection_status || 'Unavailable', icon: ShieldCheck, tone: 'emerald', isStatus: true },
              ].map(({ title, value, icon: Icon, tone, isStatus }) => (
                <article key={title} className={`dashboard-stat dashboard-stat-${tone}`}>
                  <div className="dashboard-stat-top">
                    <span className="dashboard-stat-icon"><Icon size={20} /></span>
                    <span className="dashboard-stat-trend">{isStatus ? t('liveService') : t('apiData')}</span>
                  </div>
                  <p>{title}</p>
                  <strong>{isStatus ? translateStatus(language, String(value)) : value}</strong>
                </article>
              ))}
            </section>

            <section className="dashboard-content-grid">
              <article className="dashboard-panel protection-overview">
                <div className="dashboard-panel-head">
                  <div>
                    <p className="dashboard-panel-kicker">{t('smartShield')}</p>
                    <h3>{t('protectionOverview')}</h3>
                  </div>
                  <button type="button" onClick={() => navigateTo('SmartShield')}>{t('open')} <span>→</span></button>
                </div>
                <div className="protection-overview-grid">
                  {[
                    [t('backgroundMonitoring'), protectionStatus?.background_monitoring_status],
                    [t('ruleSynchronization'), protectionStatus?.rule_sync_status],
                    [t('blockableExactHosts'), backendStatus === 'Connected' && protectionStatus
                      ? protectionStatus.blocked_domains_count
                      : t('unavailable')],
                    [t('extensionHeartbeat'), protectionStatus?.extension_last_seen_at
                      ? new Date(protectionStatus.extension_last_seen_at).toLocaleString(localeCodes[language])
                      : t('unavailable')],
                  ].map(([label, value]) => (
                    <div className="overview-metric" key={label}>
                      <span>{label}</span>
                      <strong>{typeof value === 'string' ? translateStatus(language, value) : value ?? t('unavailable')}</strong>
                    </div>
                  ))}
                </div>
              </article>

              <article className="dashboard-panel recent-activity">
                <div className="dashboard-panel-head">
                  <div>
                    <p className="dashboard-panel-kicker">{t('recordedEvents')}</p>
                    <h3>{t('recentActivity')}</h3>
                  </div>
                </div>
                {!activityLoaded ? (
                  <p className="dashboard-empty">{t('unavailable')}</p>
                ) : protectionEvents.length === 0 ? (
                  <p className="dashboard-empty">{t('noProtectionEvents')}</p>
                ) : (
                  <div className="activity-list">
                    {protectionEvents.slice(0, 5).map((event) => (
                      <div className="activity-row" key={event.id}>
                        <span className={`activity-severity ${
                          event.assessment_decision === 'CONFIRMED_MALICIOUS' ||
                          event.assessment_decision === 'CONFIRMED_PIRACY'
                            ? 'is-confirmed'
                            : event.assessment_decision === 'UNCERTAIN'
                              ? 'is-warning'
                              : 'is-unavailable'
                        }`} />
                        <div>
                          <strong>{event.domain}</strong>
                          <p>{translateStatus(language, event.assessment_decision)}</p>
                        </div>
                        <time>{new Date(event.created_at).toLocaleString(localeCodes[language])}</time>
                      </div>
                    ))}
                  </div>
                )}
              </article>
            </section>

            <section className="dashboard-health-grid">
              <article className="dashboard-panel system-health">
                <div className="dashboard-panel-head">
                  <div>
                    <p className="dashboard-panel-kicker">{t('runtime')}</p>
                    <h3>{t('systemHealth')}</h3>
                  </div>
                  <span className={`health-state ${backendStatus === 'Connected' ? 'is-live' : backendStatus === 'Disconnected' ? 'is-down' : ''}`}>
                    {translateStatus(language, backendStatus)}
                  </span>
                </div>
                <div className="health-list">
                  <div className="health-row">
                    <span className={`health-dot ${backendStatus === 'Connected' ? 'is-healthy' : backendStatus === 'Disconnected' ? 'is-down' : ''}`} />
                    <div><strong>{t('fastApiBackend')}</strong><p>{translateStatus(language, backendStatus)}</p></div>
                  </div>
                  <div className="health-row">
                    <span className={`health-dot ${protectionStatus?.background_monitoring_status === 'Active' ? 'is-healthy' : 'is-down'}`} />
                    <div><strong>{t('browserMonitoring')}</strong><p>{translateStatus(language, protectionStatus?.background_monitoring_status || 'Unavailable')}</p></div>
                  </div>
                  <div className="health-row">
                    <span className={`health-dot ${protectionStatus?.rule_sync_status === 'Active' ? 'is-healthy' : 'is-down'}`} />
                    <div><strong>{t('blockRuleSync')}</strong><p>{translateStatus(language, protectionStatus?.rule_sync_status || 'Unavailable')}</p></div>
                  </div>
                </div>
              </article>

              <article className="dashboard-panel threat-health">
                <div className="dashboard-panel-head">
                  <div>
                    <p className="dashboard-panel-kicker">{t('configuredSources')}</p>
                    <h3>{t('threatFeedStatus')}</h3>
                  </div>
                </div>
                {!feedsLoaded ? (
                  <p className="dashboard-empty">{t('unavailable')}</p>
                ) : protectionFeeds.length === 0 ? (
                  <p className="dashboard-empty">{t('noThreatFeedStatus')}</p>
                ) : (
                  <div className="feed-list">
                    {protectionFeeds.map((source) => (
                      <div className="feed-row" key={source.source}>
                        <span className={`health-dot ${source.status === 'available' ? 'is-healthy' : source.status === 'error' || source.status === 'stale' ? 'is-down' : ''}`} />
                        <div>
                          <strong>{source.source}</strong>
                          <p>{translateStatus(language, source.status)}</p>
                        </div>
                        <small>{source.last_success_at ? new Date(source.last_success_at).toLocaleString(localeCodes[language]) : t('noSuccessfulCheck')}</small>
                      </div>
                    ))}
                  </div>
                )}
              </article>
            </section>

            <section className="dashboard-modules" aria-label={t('securityModules')}>
              {[
                { name: 'BrowseSafe', desc: t('heuristicWebsiteAnalysis'), icon: Globe, tone: 'green' },
                { name: 'DownloadGuard', desc: t('staticFileHashInspection'), icon: Download, tone: 'cyan' },
                { name: 'AIGuard', desc: t('suspiciousMessageAnalysis'), icon: Bot, tone: 'lime' },
                { name: 'SmartShield', desc: t('automaticProtection'), icon: Shield, tone: 'emerald' },
              ].map(({ name, desc, icon: Icon, tone }) => (
                <button type="button" key={name} className={`dashboard-module dashboard-module-${tone}`} onClick={() => navigateTo(name)}>
                  <span className="dashboard-module-icon"><Icon size={21} /></span>
                  <span>
                    <strong>{name}</strong>
                    <small>{desc}</small>
                  </span>
                  <span className="dashboard-module-arrow">→</span>
                </button>
              ))}
            </section>
          </div>
        )}
      </main>
    </div>
  )
}

export default App
