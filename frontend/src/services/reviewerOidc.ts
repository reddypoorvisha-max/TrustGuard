import { UserManager, WebStorageStateStore } from 'oidc-client-ts'

const authority = import.meta.env.VITE_OIDC_AUTHORITY?.trim() ?? ''
const clientId = import.meta.env.VITE_OIDC_CLIENT_ID?.trim() ?? ''
const scope = import.meta.env.VITE_OIDC_SCOPE?.trim() ?? ''
const redirectUri = import.meta.env.VITE_OIDC_REDIRECT_URI?.trim() || window.location.origin
const postLogoutRedirectUri = import.meta.env.VITE_OIDC_POST_LOGOUT_REDIRECT_URI?.trim() || window.location.origin

function isSecureAuthority(value: string) {
  try {
    const url = new URL(value)
    return url.protocol === 'https:'
      && !url.username
      && !url.password
      && !url.search
      && !url.hash
  } catch {
    return false
  }
}

export const reviewerOidcConfigured = Boolean(
  isSecureAuthority(authority) && clientId && scope.split(/\s+/).includes('openid'),
)

export const reviewerOidcManager = reviewerOidcConfigured
  ? new UserManager({
      authority,
      client_id: clientId,
      redirect_uri: redirectUri,
      post_logout_redirect_uri: postLogoutRedirectUri,
      response_type: 'code',
      scope,
      userStore: new WebStorageStateStore({ store: window.sessionStorage }),
      stateStore: new WebStorageStateStore({ store: window.sessionStorage }),
      automaticSilentRenew: false,
      monitorSession: false,
    })
  : null
