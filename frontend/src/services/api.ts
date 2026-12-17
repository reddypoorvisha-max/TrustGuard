
import axios from 'axios'

export interface HealthResponse {
  status: string
  application: string
  message: string
}

export interface DashboardStats {
  websites_checked: number
  downloads_scanned: number
  threats_detected: number
  ai_analyses: number
  protection_status: string
}

export interface AIAnalysisResult {
  submitted_text: string
  category: string
  risk_level: 'Low' | 'Medium' | 'High' | 'Unknown'
  risk_score: number
  warning_indicators: string[]
  explanation: string
  recommended_actions: string[]
  analysis_timestamp: string
  analysis_method: string
  limitations: string[]
}

export interface AIAnalysisHistory {
  id: number
  category: string
  text_length: number
  risk_level: string
  risk_score: number
  warning_indicators: string
  explanation: string
  analysis_method: string
  created_at: string
}

export interface BrowseCheckResponse {
  submitted_url: string
  risk_level: 'Low' | 'Medium' | 'High' | 'Unknown'
  risk_score: number
  reasons: string[]
  scan_timestamp: string
  scan_method: string
  limitations: string[]
}

export interface DownloadScanResult {
  filename: string
  file_type: string
  file_size: number
  sha256: string
  risk_level: 'Low' | 'Medium' | 'High' | 'Unknown'
  risk_score: number
  scan_status: string
  reasons: string[]
  scan_timestamp: string
  scan_method: string
  limitations: string[]
}

export interface DownloadScanHistory {
  id: number
  filename: string
  file_type: string
  file_size: number
  sha256: string | null
  scan_status: string
  risk_level: string
  detected_reason: string | null
  created_at: string
}

export interface WebsiteScan {
  id: number
  url: string
  domain: string
  risk_level: string
  scan_status: string
  detected_reason: string | null
  created_at: string
}

export interface ProtectionEvent {
  id: number
  domain: string
  event_type: string
  assessment_decision: string
  threat_category: string
  evidence_source: string | null
  evidence_status: string
  explanation: string
  recommended_action: string
  blocking_action: string
  feed_verification_status: string
  source_verified_at: string | null
  created_at: string
}

export interface BlockedDomain {
  domain: string
  threat_category: string
  source: string
  evidence_status: string
  verified_at: string
  expires_at: string
}

export interface ThreatFeedStatus {
  source: string
  enabled: boolean
  status: string
  last_attempted_at: string | null
  last_success_at: string | null
  last_error: string | null
}

export interface ProtectionStatus {
  protection_status: string
  background_monitoring_status: string
  rule_sync_status: string
  extension_last_seen_at: string | null
  blocked_domains_count: number
  uncertain_warnings: number
  piracy_classifications: number
  last_feed_update: string | null
  piracy_blocking_enabled: boolean
  google_disclosure_acknowledged: boolean
  sources: ThreatFeedStatus[]
  limitations: string[]
}

export interface ProtectionSettings {
  google_disclosure_acknowledged: boolean
  piracy_blocking_enabled: boolean
  piracy_blocking_available: boolean
}

export interface PiracyCatalogueEntry {
  id: number
  domain: string
  source_name: string
  source_url: string
  evidence: string
  classification_status: string
  reviewed_at: string
}

export interface SafeAlternative {
  category: string
  service_name: string
  domain: string
  reason: string
  source_name: string
  source_url: string
  verified_at: string
}

export interface SafeAlternativeEntry extends SafeAlternative {
  id: number
  active: boolean
  approval_status: string
  reviewer_subject: string | null
}

export interface SafeAlternativeProposal extends SafeAlternative {
  id: number
  safe_alternative_id: number | null
  status: string
  proposed_by: string
  proposed_at: string
  reviewed_by: string | null
  reviewed_at: string | null
  review_note: string | null
}

export interface SafeAlternativeAuditLog {
  id: number
  safe_alternative_id: number | null
  proposal_id: number | null
  action: string
  actor_subject: string
  detail: string
  occurred_at: string
}

export interface SafeAlternativeManagement {
  entries: SafeAlternativeEntry[]
  proposals: SafeAlternativeProposal[]
  audit_log: SafeAlternativeAuditLog[]
}

export interface SafeAlternativeSubmission {
  category: string
  service_name: string
  domain: string
  reason: string
  source_name: string
  source_url: string
  verified_at: string
}

function reviewerConfig(idToken: string) {
  return { headers: { Authorization: `Bearer ${idToken}` } }
}

const api = axios.create({
  baseURL: 'http://127.0.0.1:8001',
  timeout: 10000,
})

export const getHealth = async (): Promise<HealthResponse> => {
  const response = await api.get<HealthResponse>('/api/health')
  return response.data
}

export const getDashboardStats = async (): Promise<DashboardStats> => {
  const response = await api.get<DashboardStats>('/api/dashboard/stats')
  return response.data
}

export const checkWebsite = async (url: string): Promise<BrowseCheckResponse> => {
  const response = await api.post<BrowseCheckResponse>('/api/browse/check', { url })
  return response.data
}

export const scanDownload = async (file: File): Promise<DownloadScanResult> => {
  const formData = new FormData()
  formData.append('file', file)
  const response = await api.post<DownloadScanResult>('/api/download/scan', formData, {
    headers: { 'Content-Type': 'multipart/form-data' },
  })
  return response.data
}

export const analyzeMessage = async (text: string, category: string): Promise<AIAnalysisResult> => {
  const response = await api.post<AIAnalysisResult>('/api/ai/analyze', { text, category })
  return response.data
}

export const getRecentAIAnalyses = async (limit = 20): Promise<AIAnalysisHistory[]> => {
  const response = await api.get<AIAnalysisHistory[]>('/api/ai/analyses', { params: { limit } })
  return response.data
}

export const getRecentDownloadScans = async (limit = 20): Promise<DownloadScanHistory[]> => {
  const response = await api.get<DownloadScanHistory[]>('/api/scans/downloads', { params: { limit } })
  return response.data
}

export const getRecentWebsiteScans = async (limit = 20): Promise<WebsiteScan[]> => {
  const response = await api.get<WebsiteScan[]>('/api/scans/websites', { params: { limit } })
  return response.data
}

export const getProtectionStatus = async (): Promise<ProtectionStatus> => {
  const response = await api.get<ProtectionStatus>('/api/protection/status')
  return response.data
}

export const getProtectionEvents = async (limit = 50): Promise<ProtectionEvent[]> => {
  const response = await api.get<ProtectionEvent[]>('/api/protection/events', { params: { limit } })
  return response.data
}

export const updateProtectionEventRuleStatus = async (eventId: number, installed: boolean): Promise<ProtectionEvent> => {
  const response = await api.post<ProtectionEvent>(`/api/protection/events/${eventId}/rule-status`, { installed })
  return response.data
}

export const getBlockedDomains = async (): Promise<BlockedDomain[]> => {
  const response = await api.get<BlockedDomain[]>('/api/protection/blocked-domains')
  return response.data
}

export const getProtectionFeeds = async (): Promise<ThreatFeedStatus[]> => {
  const response = await api.get<ThreatFeedStatus[]>('/api/protection/feeds')
  return response.data
}

export const getProtectionSettings = async (): Promise<ProtectionSettings> => {
  const response = await api.get<ProtectionSettings>('/api/protection/settings')
  return response.data
}

export const updateProtectionSettings = async (
  settings: Partial<Pick<ProtectionSettings, 'google_disclosure_acknowledged' | 'piracy_blocking_enabled'>>,
): Promise<ProtectionSettings> => {
  const response = await api.put<ProtectionSettings>('/api/protection/settings', settings)
  return response.data
}

export const refreshProtectionFeeds = async (): Promise<ThreatFeedStatus[]> => {
  const response = await api.post<ThreatFeedStatus[]>('/api/protection/feeds/refresh')
  return response.data
}

export const getPiracyCatalogue = async (): Promise<PiracyCatalogueEntry[]> => {
  const response = await api.get<PiracyCatalogueEntry[]>('/api/protection/piracy-catalogue')
  return response.data
}

export const getProtectionAlternatives = async (category: string): Promise<SafeAlternative[]> => {
  const response = await api.get<SafeAlternative[]>('/api/protection/alternatives', { params: { category } })
  return response.data
}

export const getSafeAlternativeManagement = async (idToken: string): Promise<SafeAlternativeManagement> => {
  const response = await api.get<SafeAlternativeManagement>(
    '/api/admin/safe-alternatives',
    reviewerConfig(idToken),
  )
  return response.data
}

export const proposeSafeAlternative = async (
  idToken: string,
  submission: SafeAlternativeSubmission,
): Promise<SafeAlternativeProposal> => {
  const response = await api.post<SafeAlternativeProposal>(
    '/api/admin/safe-alternatives',
    submission,
    reviewerConfig(idToken),
  )
  return response.data
}

export const proposeSafeAlternativeUpdate = async (
  idToken: string,
  alternativeId: number,
  submission: SafeAlternativeSubmission,
): Promise<SafeAlternativeProposal> => {
  const response = await api.post<SafeAlternativeProposal>(
    `/api/admin/safe-alternatives/${alternativeId}/proposals`,
    submission,
    reviewerConfig(idToken),
  )
  return response.data
}

export const updateSafeAlternativeProposal = async (
  idToken: string,
  proposalId: number,
  submission: SafeAlternativeSubmission,
): Promise<SafeAlternativeProposal> => {
  const response = await api.put<SafeAlternativeProposal>(
    `/api/admin/safe-alternatives/proposals/${proposalId}`,
    submission,
    reviewerConfig(idToken),
  )
  return response.data
}

export const decideSafeAlternativeProposal = async (
  idToken: string,
  proposalId: number,
  decision: 'approve' | 'reject',
  reviewNote: string,
): Promise<SafeAlternativeEntry | SafeAlternativeProposal> => {
  const response = await api.post<SafeAlternativeEntry | SafeAlternativeProposal>(
    `/api/admin/safe-alternatives/proposals/${proposalId}/${decision}`,
    { review_note: reviewNote || null },
    reviewerConfig(idToken),
  )
  return response.data
}

export const deactivateSafeAlternative = async (
  idToken: string,
  alternativeId: number,
): Promise<SafeAlternativeEntry> => {
  const response = await api.post<SafeAlternativeEntry>(
    `/api/admin/safe-alternatives/${alternativeId}/deactivate`,
    {},
    reviewerConfig(idToken),
  )
  return response.data
}

export default api
