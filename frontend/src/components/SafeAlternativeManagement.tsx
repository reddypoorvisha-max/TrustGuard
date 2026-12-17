import axios from 'axios'
import { useCallback, useEffect, useRef, useState, type FormEvent } from 'react'
import { Check, LogIn, LogOut, ShieldCheck, X } from 'lucide-react'
import {
  decideSafeAlternativeProposal,
  deactivateSafeAlternative,
  getSafeAlternativeManagement,
  proposeSafeAlternative,
  proposeSafeAlternativeUpdate,
  updateSafeAlternativeProposal,
  type SafeAlternativeEntry,
  type SafeAlternativeManagement as ManagementData,
  type SafeAlternativeProposal,
  type SafeAlternativeSubmission,
} from '../services/api'
import { reviewerOidcConfigured, reviewerOidcManager } from '../services/reviewerOidc'
import { localeCodes, translate, translateText, translateStatus, type Language } from '../i18n'

type AuthStatus = 'loading' | 'unconfigured' | 'signedOut' | 'authorized' | 'unauthorized' | 'error'
type EditTarget = { type: 'proposal' | 'entry'; id: number } | null

interface ProposalForm {
  serviceName: string
  domain: string
  reason: string
  sourceName: string
  sourceUrl: string
  verifiedDate: string
}

const emptyForm: ProposalForm = {
  serviceName: '',
  domain: '',
  reason: '',
  sourceName: '',
  sourceUrl: '',
  verifiedDate: '',
}

function dateInputValue(value: string) {
  const date = new Date(value)
  return Number.isNaN(date.getTime()) ? '' : date.toISOString().slice(0, 10)
}

function statusKey(value: string) {
  const keys: Record<string, Parameters<typeof translate>[1]> = {
    pending: 'statusPending',
    approved: 'statusApproved',
    rejected: 'statusRejected',
    proposed: 'actionProposed',
    update_proposed: 'actionUpdateProposed',
    proposal_updated: 'actionProposalUpdated',
    approved_update: 'actionUpdateApproved',
    update_approved: 'actionUpdateApproved',
    rejected_update: 'actionRejected',
    deactivated: 'actionDeactivated',
  }
  return keys[value] || null
}

function errorText(language: Language, error: unknown) {
  if (axios.isAxiosError<{ detail?: unknown }>(error)) {
    const detail = error.response?.data.detail
    if (typeof detail === 'string') return translateText(language, detail)
    if (Array.isArray(detail)) return translate(language, 'reviewerInputInvalid')
  }
  return translate(language, 'catalogueActionFailed')
}

export default function SafeAlternativeManagement({ language }: { language: Language }) {
  const t = (key: Parameters<typeof translate>[1]) => translate(language, key)
  const [authStatus, setAuthStatus] = useState<AuthStatus>(
    reviewerOidcConfigured && reviewerOidcManager ? 'loading' : 'unconfigured',
  )
  const [idToken, setIdToken] = useState('')
  const [reviewerSubject, setReviewerSubject] = useState('')
  const [management, setManagement] = useState<ManagementData | null>(null)
  const [form, setForm] = useState<ProposalForm>(emptyForm)
  const [editTarget, setEditTarget] = useState<EditTarget>(null)
  const [reviewNotes, setReviewNotes] = useState<Record<number, string>>({})
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const initialized = useRef(false)

  const loadManagement = useCallback(async (token: string) => {
    try {
      const data = await getSafeAlternativeManagement(token)
      setManagement(data)
      setAuthStatus('authorized')
      setError('')
    } catch (loadError) {
      const status = axios.isAxiosError(loadError) ? loadError.response?.status : undefined
      if (status === 403) {
        setAuthStatus('unauthorized')
        setError(translate(language, 'reviewerNotAuthorized'))
      } else if (status === 401) {
        setAuthStatus('signedOut')
        setError(translate(language, 'reviewerAuthenticationFailed'))
      } else {
        setAuthStatus('error')
        setError(errorText(language, loadError))
      }
    }
  }, [language])

  useEffect(() => {
    if (initialized.current) return
    initialized.current = true
    if (!reviewerOidcConfigured || !reviewerOidcManager) {
      return
    }

    const callbackPending = new URLSearchParams(window.location.search).has('code')
      && new URLSearchParams(window.location.search).has('state')
    const userPromise = callbackPending
      ? reviewerOidcManager.signinRedirectCallback()
      : reviewerOidcManager.getUser()

    userPromise
      .then(async (user) => {
        if (callbackPending) {
          window.history.replaceState({}, document.title, `${window.location.pathname}${window.location.hash}`)
        }
        if (!user || user.expired || !user.id_token) {
          setAuthStatus('signedOut')
          return
        }
        setIdToken(user.id_token)
        setReviewerSubject(typeof user.profile.sub === 'string' ? user.profile.sub : '')
        await loadManagement(user.id_token)
      })
      .catch((authError: unknown) => {
        console.error('Reviewer sign-in failed:', authError)
        setAuthStatus('error')
        setError(translate(language, 'reviewerAuthenticationFailed'))
      })
  }, [language, loadManagement])

  const startSignIn = async () => {
    if (!reviewerOidcManager) return
    setError('')
    try {
      await reviewerOidcManager.signinRedirect()
    } catch (authError) {
      console.error('Could not start reviewer sign-in:', authError)
      setError(t('reviewerAuthenticationFailed'))
    }
  }

  const signOut = async () => {
    if (!reviewerOidcManager) return
    setError('')
    try {
      await reviewerOidcManager.signoutRedirect()
    } catch (authError) {
      console.error('Could not sign out reviewer:', authError)
      await reviewerOidcManager.removeUser()
      setIdToken('')
      setManagement(null)
      setAuthStatus('signedOut')
    }
  }

  const resetForm = () => {
    setForm(emptyForm)
    setEditTarget(null)
  }

  const beginProposalEdit = (proposal: SafeAlternativeProposal) => {
    setForm({
      serviceName: proposal.service_name,
      domain: proposal.domain,
      reason: proposal.reason,
      sourceName: proposal.source_name,
      sourceUrl: proposal.source_url,
      verifiedDate: dateInputValue(proposal.verified_at),
    })
    setEditTarget({ type: 'proposal', id: proposal.id })
  }

  const beginEntryUpdate = (entry: SafeAlternativeEntry) => {
    setForm({
      serviceName: entry.service_name,
      domain: entry.domain,
      reason: entry.reason,
      sourceName: entry.source_name,
      sourceUrl: entry.source_url,
      verifiedDate: dateInputValue(entry.verified_at),
    })
    setEditTarget({ type: 'entry', id: entry.id })
  }

  const handleSubmit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault()
    if (!idToken) return
    setBusy(true)
    setError('')
    setNotice('')
    const submission: SafeAlternativeSubmission = {
      category: 'piracy',
      service_name: form.serviceName.trim(),
      domain: form.domain.trim(),
      reason: form.reason.trim(),
      source_name: form.sourceName.trim(),
      source_url: form.sourceUrl.trim(),
      verified_at: new Date(`${form.verifiedDate}T12:00:00`).toISOString(),
    }
    try {
      if (editTarget?.type === 'proposal') {
        await updateSafeAlternativeProposal(idToken, editTarget.id, submission)
      } else if (editTarget?.type === 'entry') {
        await proposeSafeAlternativeUpdate(idToken, editTarget.id, submission)
      } else {
        await proposeSafeAlternative(idToken, submission)
      }
      resetForm()
      setNotice(t('proposalSaved'))
      await loadManagement(idToken)
    } catch (submitError) {
      setError(errorText(language, submitError))
    } finally {
      setBusy(false)
    }
  }

  const handleDecision = async (proposalId: number, decision: 'approve' | 'reject') => {
    if (!idToken) return
    setBusy(true)
    setError('')
    setNotice('')
    try {
      await decideSafeAlternativeProposal(idToken, proposalId, decision, reviewNotes[proposalId] || '')
      setReviewNotes((current) => ({ ...current, [proposalId]: '' }))
      await loadManagement(idToken)
    } catch (decisionError) {
      setError(errorText(language, decisionError))
    } finally {
      setBusy(false)
    }
  }

  const handleDeactivate = async (entryId: number) => {
    if (!idToken || !window.confirm(t('confirmDeactivate'))) return
    setBusy(true)
    setError('')
    setNotice('')
    try {
      await deactivateSafeAlternative(idToken, entryId)
      await loadManagement(idToken)
    } catch (deactivateError) {
      setError(errorText(language, deactivateError))
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="module-page reviewer-page">
      <section className="module-hero">
        <div className="module-hero-icon"><ShieldCheck size={25} /></div>
        <div>
          <p className="module-eyebrow">{t('settings')}</p>
          <h3>{t('safeAlternativeReview')}</h3>
          <p>{t('reviewerAccessDescription')}</p>
        </div>
      </section>

      <section className="module-panel reviewer-access-panel">
        <div className="reviewer-access-heading">
          <div>
            <p className="module-panel-kicker">{t('reviewerIdentity')}</p>
            <strong>{reviewerSubject || (authStatus === 'loading' ? t('reviewerLoading') : t('unavailable'))}</strong>
          </div>
          {authStatus === 'authorized' ? (
            <button type="button" className="reviewer-secondary-button" onClick={() => void signOut()}>
              <LogOut size={16} /> {t('reviewerSignOut')}
            </button>
          ) : authStatus === 'signedOut' ? (
            <button type="button" className="reviewer-primary-button" onClick={() => void startSignIn()}>
              <LogIn size={16} /> {t('reviewerSignIn')}
            </button>
          ) : null}
        </div>
        {authStatus === 'unconfigured' && <p className="reviewer-message">{t('reviewerConfigurationMissing')}</p>}
        {authStatus === 'unauthorized' && <p className="reviewer-message is-error">{t('reviewerNotAuthorized')}</p>}
        {authStatus === 'loading' && <p className="reviewer-message" role="status">{t('reviewerLoading')}</p>}
        {authStatus === 'error' && <p className="reviewer-message is-error" role="alert">{error}</p>}
        {authStatus === 'signedOut' && error && <p className="reviewer-message is-error" role="alert">{error}</p>}
      </section>

      {authStatus === 'authorized' && (
        <>
          {error && <p className="reviewer-message is-error" role="alert">{error}</p>}
          {notice && <p className="reviewer-message is-success" role="status">{notice}</p>}

          <section className="module-panel reviewer-form-panel">
            <div className="reviewer-section-heading">
              <div>
                <p className="module-panel-kicker">{t('catalogueProposal')}</p>
                <h3>{editTarget ? t(editTarget.type === 'proposal' ? 'editProposal' : 'submitUpdateProposal') : t('catalogueProposal')}</h3>
              </div>
            </div>
            <form className="reviewer-form" onSubmit={(event) => void handleSubmit(event)}>
              <label>
                <span>{t('websiteName')}</span>
                <input required minLength={2} maxLength={120} value={form.serviceName} onChange={(event) => setForm({ ...form, serviceName: event.target.value })} />
              </label>
              <label>
                <span>{t('domain')}</span>
                <input required minLength={3} maxLength={253} value={form.domain} onChange={(event) => setForm({ ...form, domain: event.target.value })} />
              </label>
              <label>
                <span>{t('serviceCategory')}</span>
                <select defaultValue="piracy" aria-label={t('serviceCategory')}>
                  <option value="piracy">{t('piracyCategory')}</option>
                </select>
              </label>
              <label>
                <span>{t('verificationDate')}</span>
                <input required type="date" value={form.verifiedDate} onChange={(event) => setForm({ ...form, verifiedDate: event.target.value })} />
              </label>
              <label className="reviewer-form-wide">
                <span>{t('suitabilityReason')}</span>
                <textarea required minLength={10} maxLength={500} rows={3} value={form.reason} onChange={(event) => setForm({ ...form, reason: event.target.value })} />
              </label>
              <label>
                <span>{t('verificationSourceName')}</span>
                <input required minLength={2} maxLength={120} value={form.sourceName} onChange={(event) => setForm({ ...form, sourceName: event.target.value })} />
              </label>
              <label>
                <span>{t('verificationSourceUrl')}</span>
                <input required type="url" minLength={8} maxLength={2048} value={form.sourceUrl} onChange={(event) => setForm({ ...form, sourceUrl: event.target.value })} />
              </label>
              <div className="reviewer-form-actions">
                <button type="submit" className="reviewer-primary-button" disabled={busy}>
                  <Check size={16} /> {busy ? t('saving') : editTarget?.type === 'entry' ? t('submitUpdateProposal') : t('submitProposal')}
                </button>
                {editTarget && (
                  <button type="button" className="reviewer-secondary-button" onClick={resetForm} disabled={busy}>
                    <X size={16} /> {t('cancel')}
                  </button>
                )}
              </div>
            </form>
          </section>

          <section className="module-panel reviewer-list-panel">
            <div className="reviewer-section-heading">
              <div>
                <p className="module-panel-kicker">{t('reviewerAccessDescription')}</p>
                <h3>{t('pendingProposals')}</h3>
              </div>
            </div>
            {!management?.proposals.some((proposal) => proposal.status === 'pending') ? (
              <p className="reviewer-empty">{t('noPendingProposals')}</p>
            ) : (
              <div className="reviewer-record-list">
                {management.proposals.filter((proposal) => proposal.status === 'pending').map((proposal) => (
                  <article className="reviewer-record" key={proposal.id}>
                    <div className="reviewer-record-heading">
                      <div>
                        <strong>{proposal.service_name}</strong>
                        <span>{proposal.domain}</span>
                      </div>
                      <span className="reviewer-status">{translateStatus(language, proposal.status)}</span>
                    </div>
                    <p>{proposal.reason}</p>
                    <div className="reviewer-record-meta">
                      <span>{t('proposedBy')}: {proposal.proposed_by}</span>
                      <span>{t('verifiedOn')}: {new Date(proposal.verified_at).toLocaleDateString(localeCodes[language])}</span>
                      <span>{proposal.source_name} · {proposal.source_url}</span>
                    </div>
                    <label className="reviewer-review-note">
                      <span>{t('reviewNote')}</span>
                      <input
                        value={reviewNotes[proposal.id] || ''}
                        placeholder={t('reviewNotePlaceholder')}
                        maxLength={1000}
                        onChange={(event) => setReviewNotes((current) => ({ ...current, [proposal.id]: event.target.value }))}
                      />
                    </label>
                    <div className="reviewer-record-actions">
                      <button type="button" className="reviewer-secondary-button" onClick={() => beginProposalEdit(proposal)} disabled={busy}>
                        {t('editProposal')}
                      </button>
                      <button type="button" className="reviewer-primary-button" onClick={() => void handleDecision(proposal.id, 'approve')} disabled={busy}>
                        {t('approve')}
                      </button>
                      <button type="button" className="reviewer-danger-button" onClick={() => void handleDecision(proposal.id, 'reject')} disabled={busy}>
                        {t('reject')}
                      </button>
                    </div>
                  </article>
                ))}
              </div>
            )}
          </section>

          <section className="module-panel reviewer-list-panel">
            <div className="reviewer-section-heading">
              <div>
                <p className="module-panel-kicker">{t('verifiedAlternatives')}</p>
                <h3>{t('catalogueEntries')}</h3>
              </div>
            </div>
            {!management?.entries.length ? (
              <p className="reviewer-empty">{t('noCatalogueEntries')}</p>
            ) : (
              <div className="reviewer-record-list">
                {management.entries.map((entry) => (
                  <article className="reviewer-record" key={entry.id}>
                    <div className="reviewer-record-heading">
                      <div>
                        <strong>{entry.service_name}</strong>
                        <span>{entry.domain}</span>
                      </div>
                      <span className={`reviewer-status ${entry.active ? 'is-active' : ''}`}>
                        {translateStatus(language, entry.active ? entry.approval_status : 'Inactive')}
                      </span>
                    </div>
                    <p>{entry.reason}</p>
                    <div className="reviewer-record-meta">
                      <span>{t('serviceCategory')}: {t('piracyCategory')}</span>
                      <span>{t('reviewedBy')}: {entry.reviewer_subject || t('unavailable')}</span>
                      <span>{entry.source_name} · {entry.source_url}</span>
                    </div>
                    <div className="reviewer-record-actions">
                      <button type="button" className="reviewer-secondary-button" onClick={() => beginEntryUpdate(entry)} disabled={busy}>
                        {t('submitUpdateProposal')}
                      </button>
                      {entry.active && entry.approval_status === 'approved' && (
                        <button type="button" className="reviewer-danger-button" onClick={() => void handleDeactivate(entry.id)} disabled={busy}>
                          {t('deactivate')}
                        </button>
                      )}
                    </div>
                  </article>
                ))}
              </div>
            )}
          </section>

          <section className="module-panel reviewer-list-panel">
            <div className="reviewer-section-heading">
              <div>
                <p className="module-panel-kicker">{t('recordedHistory')}</p>
                <h3>{t('auditHistory')}</h3>
              </div>
            </div>
            {!management?.audit_log.length ? (
              <p className="reviewer-empty">{t('noAuditEntries')}</p>
            ) : (
              <div className="reviewer-audit-list">
                {management.audit_log.map((record) => (
                  <article key={record.id}>
                    <strong>{statusKey(record.action) ? t(statusKey(record.action)!) : record.action}</strong>
                    <span>{record.actor_subject}</span>
                    <time>{new Date(record.occurred_at).toLocaleString(localeCodes[language])}</time>
                  </article>
                ))}
              </div>
            )}
          </section>
        </>
      )}
    </div>
  )
}
