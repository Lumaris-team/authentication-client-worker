# Identity, security and cryptography audit

## Current identity flow

`authentication-client-worker` currently authenticates one configured account identity per Worker instance with `MAIN_USERNAME` and `MAIN_PASSWORD` (and optionally a separate parent password). It issues an HS256 JWT and opaque, rotating session proofs. `SessionRegistry` keeps the session state in a Durable Object. Browser sign-in also requires a server-verified Cloudflare Turnstile token. Account creation is intentionally not exposed: `signup-worker` is a template and the public sign-up page says registration is closed.

The login history stores a SHA-256 fingerprint of the connecting IP/network rather than the address. Because IP addresses have a small search space, this unsalted hash is pseudonymous data and can be enumerated; it should not be treated as anonymized. The owner can block or unblock a network from the login history. A blocked network is rejected before credential verification; the existing behavior and the “cannot block your current network” guard are covered by regression tests. This is a per-account network fingerprint list, not a configurable CIDR/IP policy, and it is not an organization-wide firewall. There is no expiry/retention setting for these login-history and block rows today.

## Identity providers and passkeys

Google, Apple and GitHub sign-in are not implemented. A secure implementation needs an account identity/linking model, provider-specific OAuth/OIDC configuration and redirect URIs, state/nonce validation, server-side code exchange and ID-token validation, account recovery/linking rules, and credentials supplied by the operator. None of those credentials are present or added here. The current Worker has no per-user account store where provider subjects can be linked safely.

Passkeys are not implemented in this worker either. WebAuthn needs a registration ceremony after an authorized account session, single-use server challenges, an RP ID/origin configuration, a credential/public-key store, assertion verification and counter handling, plus recovery and revocation behavior. Implementing only browser prompts would not authenticate a user. The sign-in UI now identifies the available password flow and says the provider/passkey choices are not configured.

`signup-worker`, `security-client-worker`, and `security-lumaris-worker` contain template handlers and do not implement account enrollment or AI security actions. There is no account-stop/block action in those workers to adjust. Any future AI signal should remain an alert or recommendation until a person explicitly confirms a separate account action.

## Cryptographic protocol review

The repository-wide source scan found these application-level mechanisms:

| Area | Current mechanism | PQC assessment |
| --- | --- | --- |
| Account JWT (`authentication-client-worker`) | HS256 (HMAC-SHA-256) | Symmetric MAC; Grover affects brute-force margins, but a sufficiently random secret and current format remain usable. Changing the token format/secret contract needs versioning and coordinated migration, so no change is made. |
| Password storage (`authentication-client-worker`) | Iterated PBKDF2-HMAC-SHA-256 with random salt | No post-quantum KDF is available in the platform runtime. Keep current format and migration path. |
| Session IDs, proofs and codes | Platform CSPRNG (`crypto.randomUUID`, `crypto.getRandomValues`), SHA-256 fingerprints | Uses the platform random source and standard hashes; no custom cryptography added. |
| Admin WebAuthn (`admin-worker`, read-only audit) | WebAuthn ES256 / ECDSA P-256 + SHA-256 | Not post-quantum. Replacing it would require client/authenticator and stored-key migration; it is outside this implementation scope. |
| VM account data (`signin-virtual-machine`, read-only audit) | AES-256-GCM, HKDF-SHA-256, HMAC-SHA-256 | Symmetric primitives, no PQC hybrid KEM/signature. Existing ciphertext/key format cannot be changed safely without versioned migration. |
| MEGA file storage (`mega-client-worker`) | `megajs` protocol and MEGA-managed file encryption; HTTPS/TLS transport | No PQC application hybrid is exposed by this code. Do not patch third-party MEGA protocol internals. |
| Provider/network calls | HTTPS through Workers/Fetch and managed platform connections | TLS is controlled by Cloudflare/runtime and upstream services. |

## Cloudflare transport protection

Cloudflare's documentation, updated 2026-12-21, lists hybrid `X25519MLKEM768` key agreement for TLS 1.3 traffic from compatible visitors to proxied hostnames, including Workers and Pages. The setting is negotiated by Cloudflare and the connecting browser; application code does not select it. Cloudflare says the internal network is mostly migrated, with a remaining long tail. A Worker `fetch()` to a third-party host has a separate outbound TLS leg, and end-to-end PQ protection depends on what that destination supports. Therefore this source audit cannot claim that every Lumaris request or provider call is PQ-protected. The Cloudflare zone's TLS 1.3 setting, individual negotiated groups, and outbound third-party compatibility were not verified in the Cloudflare dashboard. Enforcing TLS 1.3 or PQ-only would risk excluding older clients or failing calls to incompatible origins, so no stricter zone policy was applied.

No compatible application-level replacement was found for ES256 WebAuthn or the existing JWT/password formats. No experimental dependency or custom cryptography was introduced. The application hash/MAC primitives remain at their current formats; Cloudflare-managed hybrid TLS protects supported transport legs where negotiated, but does not make stored passwords, bearer tokens or WebAuthn signatures post-quantum. This is a source review of protocol declarations and call sites, not a formal cryptographic certification or a provider-side TLS configuration audit.

## Data protection and minors

The sign-up page now says that online registration is closed, describes the credential needed for access, and tells users to clarify guardian authorization before supplying school data for a minor. The sign-in page links to the existing privacy information and describes the currently available login methods. This wording does not establish legal compliance.

The admin-worker now has a migration and audit trail for access to accounts flagged as belonging to minors. It records actor, target account, action, reason and timestamp, requires a reason for writes to flagged accounts, and supports retention cleanup. Migration `admin-worker/migrations/0003_minor_accounts.sql` must still be applied to the production admin D1 before these writes can run; no worker was deployed. Before enabling enrollment or broader minor-account access, the service owner and qualified privacy/legal reviewers should confirm the lawful basis and age/guardian workflow, information notices and consent records, purpose limitation, provider data transfers, retention/deletion periods, rights handling, security incident handling, and any school/controller agreements. This code does not establish legal compliance.

## Operator dependencies for future identity methods

Do not enable a provider until the owner configures its client credentials, exact callback URLs and production domain/RP ID, and validates identity linking, account recovery and support procedures. Test credentials and production credentials must remain outside source control. Passkey rollout additionally needs a credential store, enrollment UX and a recovery route before the sign-in button can be enabled.
