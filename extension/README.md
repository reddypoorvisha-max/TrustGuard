# TrustGuard BrowseSafe protection

This Manifest V3 extension preserves the manual popup scanner and adds background
top-level navigation assessment. It sends a normalized hostname to the local
FastAPI backend at `http://127.0.0.1:8001`; it does not read page contents,
passwords, forms, cookies, or transmit URL paths, query strings, or fragments.
The existing manual BrowseSafe scanner now submits the active origin root only.

## Permissions

- `activeTab`: keeps the existing user-invoked popup scan limited to the active tab.
- `webNavigation`: observes top-level navigation URLs so the extension can extract
  only the hostname after a navigation commits.
- `declarativeNetRequest`: installs pre-request block rules for fresh,
  source-backed exact hosts. Rules cover HTTP and HTTPS main-frame navigations,
  not subdomains, and do not match page resources.
- `storage`: retains warning de-duplication and rule-expiry metadata across
  service-worker restarts.
- `alarms`: periodically checks rule freshness and reports extension status.
- `notifications`: shows non-blocking warnings for uncertain and unavailable
  assessments.
- Host permission `http://127.0.0.1:8001/*`: permits communication with this
  project's local backend only. No broad website host permission or content
  script is used.

## Threat-source setup

Copy `backend/.env.example` to `backend/.env` and add credentials only on the
backend. Sources remain unconfigured by default; the extension reports
verification as unavailable rather than treating sites as safe.

- **Google Safe Browsing v4** is non-commercial only and requires a Google API
  key. In SmartShield, the user must first acknowledge the visible data-sharing
  and protection disclaimer. The adapter sends only `https://<hostname>/`,
  because the official lookup API requires URLs; this origin-only check can miss
  path-specific entries. Google matches are advisory and never authorize a
  domain-wide block. Warnings include Google's required attribution and advisory
  link. Review the [official usage restrictions](https://developers.google.com/safe-browsing/v4/usage-limits)
  and [Lookup API](https://developers.google.com/safe-browsing/v4/lookup-api).
- **OpenPhish Community Feed** is opt-in with
  `TRUSTGUARD_OPENPHISH_ENABLED=true`. Its official page lists a 12-hour update
  frequency and text feed; its terms restrict use to personal or qualifying
  academic/independent research and prohibit redistribution. TrustGuard stores
  hostnames only, discards feed paths, and treats a hostname match as uncertain
  (warning only). Do not redistribute feed-derived data. Review the
  [feed details](https://openphish.com/phishing_feeds.html) and
  [terms](https://openphish.com/terms.html) before enabling it.
- **URLhaus Community API** requires an `Auth-Key` from the official
  [abuse.ch authentication portal](https://auth.abuse.ch/). The host lookup
  submits only a hostname. A block rule is eligible only when URLhaus reports
  a malware-download URL on that exact host as online and added within 48 hours.
  The provider's documented host lookup and current fair-use terms are at the
  [URLhaus API documentation](https://urlhaus-api.abuse.ch/) and
  [community API terms](https://abuse.ch/terms-of-use/).

Keys are loaded from the backend environment or `backend/.env`; never place
them in this extension, the frontend, or source control. Source errors and
stale results remain visible and do not become successful or safe results.

## Piracy and alternatives

The piracy catalogue is separate from phishing/malware indicators and starts
empty. Its blocking switch is off. Adding a reviewed entry and enabling its
blocking requires the explicit backend setting
`TRUSTGUARD_PIRACY_POLICY_REVIEWED=true`; entries need a source, evidence, and a
review date no more than 90 days old. No domain is classified from its name or
streaming/download functionality. There are no preloaded piracy entries or
verified alternatives, so the interface says when no alternative is available.

## Timing and limitations

Declarative rules block matching main-frame requests before they are sent. The
background assessment uses `webNavigation.onCommitted`, which runs after the
new document commits; a newly discovered host may already have received its
first request. The extension warns and synchronizes a rule for later
navigations; it does not claim to undo or prevent that initial connection.
Only fresh, exact-host rules from approved evidence are installed. Heuristic
BrowseSafe scores, Google URL-level matches, and OpenPhish host matches do not
cause automatic domain blocking. Piracy blocking remains disabled until its
policy and catalogue are reviewed.

TrustGuard is an academic demonstration, not antivirus software or a guarantee
that a site is safe. Unknown results and unavailable sources remain explicitly
unverified. Extension settings and event history are local to the project's
SQLite database and Chrome extension storage.

To try the extension, open `chrome://extensions`, enable Developer mode, and
load the existing `extension` folder as an unpacked extension. Chrome may show
permission warnings because automatic navigation monitoring and blocking
require explicit user approval.
