# Experimental Windows service: status and reliability

These changes are limited to the experimental service branch and are not a
released client. They do not change the production VPN or prove connectivity.

## Status and diagnostics

The service window can copy an allowlisted diagnostic summary. It contains no
profile names, network addresses, server URLs, credentials, configs, exception
text or logs. It reports tunnel lifecycle state and explicitly says that server
reachability, WireGuard handshake and packet flow have not been checked.

The resource check is a user-initiated single TCP connection from the UI to an
explicit RFC1918 IPv4 address and port; it uses the OS-selected route. Success
does not verify VPN routing, application-level service, authentication, or
handshake. It doesn't scan, resolve names, retry, send payloads or log targets.
It does not run automatically or use the privileged service. Only private IPv4
is currently supported.

A memory-only history shows up to 100 changes to aggregate GUI-observed tunnel
state, without identifiers or exceptions. It is cleared on UI exit or on request
and is not a persistent audit log. Export/import currently covers *only* the
two autoconnect/reconnect flags. A strict allowlist excludes profiles, keys and
addresses. Import merely previews values; the user must explicitly save. It
cannot migrate networks, credentials, tray settings, or administrator policy.

When a system tray is available, the experimental UI has an icon and menu to
open or exit the UI. Exit does not stop the service or disconnect a tunnel.
Close hides the window only when the service-provided minimize preference is on;
without a working tray, it closes normally. Preferences belong to the service.
The tooltip indicates an unverified running tunnel, not a verified connection.
Warnings are limited to state transitions and throttled; no notifications are
sent if settings are unavailable or disabled. Missing/partial service state is
shown as unknown.

## Reconnection and limitations

The tunnel controller serializes operations per network and cleans up an owned
handle before a retry. Disabling auto-reconnect stops a queued recovery attempt
and prevents subsequent automatic retries after an in-flight recovery failure;
it never skips mandatory cleanup. A connection already in progress may finish.
Explicit manual connect remains possible. Startup autoconnect settings take
effect when the service next starts; manual disconnect is retained only until
that restart.

An internal `request_verified_recovery` primitive can serialize a cleanup and
retry after a separately verified failure, while respecting manual disconnect and
the auto-reconnect setting. It is not exposed through IPC and has no production
caller: a network-change event by itself must not call it.

## Legacy profile ACL and Setup

Before touching the installation or stopping any service, the Setup helper checks
both the existing ProgramData legacy directory and `client.json`. An ordinary
user-owned or user-writable directory is not a trustworthy source for an
unattended LocalSystem migration: even a protected file can be replaced via an
unprotected parent. Setup fails closed and preserves the old profile. A fixed
non-secret helper exit code allows a future Setup to explain this condition;
it does not fix it and must not be treated as permission to weaken the guard.

A safe migration for such legacy installations is **not yet implemented**. It
needs explicit administrator consent, a race-safe open/read of the intended source,
protection against reparse points and replacement, strict validation of all
profile data, a protected destination with durable write and a rollback plan.
Original profiles and existing WireGuard tunnel services must remain intact;
CI must simulate an ordinary-user-owned directory and adversarial changes before
using this on real machines. Do not instruct users to change existing ACLs or
owners without a separately reviewed migration procedure and backup.

Experimental Setup offers an **explicit, unchecked** clean-profile task as an
installation alternative. It keeps the legacy files untouched, does not read
or migrate them, and registers a distinct service mode which initializes an
empty protected profile only when there is no existing service-owned profile.
A pre-existing service profile is preserved and may contain networks; old
ProgramData networks are not automatically available. Re-enrollment can create
a duplicate device and is not a substitute for migration. The clean task does
not resolve incomplete RAS recovery, enrollment atomicity or automatic network
switching and is not a production release. The ordinary migration path remains
fail-closed; choosing the clean task is not administrator approval of legacy
contents. No ACLs of the legacy directory are changed.

The currently deployed server code associates an enrollment with the pair
(network, device ID). An ordinary repeat enrollment from the same machine uses
its stable machine-derived device ID and normally returns the existing member,
not a new device. Creating a distinct member would require a distinct persisted
identity; the client currently stores only one profile per network slug and
rejects repeat enrollment before issuing a request. Merely removing that check
is unsafe: the V1 pending-enrollment journal does not identify an old versus a
new member, and its recovery logic could mistake the existing profile for the
newly committed one. A future replacement workflow must preserve the previous
profile securely, bind intent and recovery to the new identity, handle an
ambiguous server response without blind retry, and explicitly handle the active
tunnel. No such workflow is enabled yet. Server tests use isolated data; they
do not change or prove the current contents of any production member database.

`service_legacy_migration.prepare_legacy_candidate` is an **inactive** first
building block: it parses a single already-captured bounded byte snapshot and
checks service-store field types, without changing files or registry. It does
not open the source, establish provenance or approve a profile, and is not
called by Setup. A successful parse does not verify the server URL, routes,
endpoint or tunnel directives. An attacker who could write the legacy directory
could already have changed those values before capture; a stable file handle or
hash cannot establish historical authenticity. Import must not auto-connect or
send tokens to a server based solely on such a candidate. A future design needs
an independent trusted way for an administrator to establish the intended
server and network identity, plus protocol-specific validation and explicit
consent bound to the exact captured data. Transactional destination creation,
conflict handling, rollback, and adversarial Windows race/reparse tests remain
unimplemented. Until then the Setup gate remains in place.

An additional inactive `service_legacy_preflight` building block compares the
candidate's HTTPS server URL to an independently supplied exact value and
runs existing protocol parsers on selected enrolled profiles. This checks only
syntax and current configuration, not provenance: the expected value must be
obtained independently, and a match cannot authenticate peers or historical
profile contents. It does not examine inactive protocol configurations, approve
the candidate, write state, contact the server or integrate with Setup.

The inactive Windows capture prototype opens the final directory and file with
no write/delete sharing, rejects reparse points on those two objects and rejects
multi-link files; it holds the handles while producing a bounded copy. This is
not an authenticated or race-proof migration: ancestors have not been fully
verified here, pre-existing writable mappings are not excluded, and contents may
have been altered before capture. A disposable-VM smoke exercises handle
sharing, links and size bounds; it cannot prove provenance or safety against all
Windows filesystem attacks. Setup does not use this prototype.

## Pause prototype (not enabled)

The tunnel controller has an in-memory pause gate: it cancels in-flight work,
requires owned-handle cleanup, and does not automatically reconnect while
paused. It preserves desired state; manual disconnect while paused wins when
resuming. Pending authorization revocation and permanent cleanup errors remain
blocking. A separate experimental journal models durable pause intent and
15-minute/until-boot expiry with an injected verified boot identity and
sleep-inclusive monotonic ticks. It holds on clock uncertainty and poisons its
state on uncertain writes. All tests use fake clocks, stores and tunnel drivers.

There is no protected production backend, verified per-boot Windows identity,
startup/timer orchestration, privileged IPC, UI, or real reboot/sleep test for
pause. A Windows loader GUID alone is not a reliable per-boot identity. Timed
pause across a changed boot currently remains unknown and needs explicit resume;
manual desired states themselves are not durable across a service restart.
Do not expose this feature to users until these gaps are resolved. Controller
status does not currently prove that all pause cleanup has finished.

Current Windows WireGuard health checks inspect service state, not a fresh
handshake or traffic. An apparently running tunnel may have no usable network.
An experimental Windows notification source subscribes to interface, IP address,
route and suspend/resume callbacks. It is not integrated with the service. Its
network events include VPN changes, and resume events alone are not evidence of
failure. A CI-only smoke tests an IP alias notification on a disposable runner;
it does not exercise physical network roaming or real sleep/resume.

A strict handshake timestamp parser can detect an increase between two reads,
but only an independently bound adapter/peer and reliable time can turn this
into evidence. WireGuard may reuse a session without a fresh handshake, so an
unchanged timestamp is unknown and must not trigger a reconnect.

There is no integrated verified physical-network snapshot provider, trusted
handshake probe, production automatic endpoint selection or verified recovery
from all crash and RAS ownership states. Do not use the tray status as proof of
VPN availability. Fake-driver unit/GUI tests cannot establish real Windows tray,
sleep, network roaming, handshake, traffic, or WORK/HOME behavior. These remain
release gates together with the existing protocol and RAS requirements.

### Disposable CI RAS cleanup observations

The application-level RAS smoke uses fake profiles and an SSTP loopback TCP
listener, not a VPN server. After IPC disconnect, terminal `error` and `blocked`
are accepted alongside `idle` only when `desired` is false: the tunnel
controller's inactive contract requires that it hold no handle. `connecting`,
`disconnecting`, `cleanup` and `retrying` do not qualify. Shutdown still must
complete and the RAS ownership journal must be empty; changing the expected UI
state does not authorize dropping a handle or bypass that check. Fake-driver
unit tests cover these controller invariants, not OS behavior.

A previous run timed out at `disconnect` with SSTP `disconnecting`; that is not
explained by the separate inactive-error assertion. Disposable CI-only tracing
now records fixed numeric operation stages and return codes for each test RAS
session, without logging identities, credentials, handle values or exception
text. It does not issue extra native status calls; a stuck stage is a hint, not
a proof of which underlying Windows component is responsible. Consecutive
successful CI runs do not prove the intermittent condition fixed.

Microsoft documents that a non-null `RasDial` handle requires `RasHangUp` even
after an error, and recommends waiting for `RasGetConnectStatus` to return
`ERROR_INVALID_HANDLE` after hangup. Here an initially invalid status has been
observed before a later valid status, so an isolated invalid result without
established lifecycle evidence cannot be treated as proof of cleanup. See
https://learn.microsoft.com/en-us/windows/win32/rras/disconnecting and
https://learn.microsoft.com/en-us/windows/win32/api/ras/nf-ras-rashangupa.
The journal continues to block unknown ownership across a crash, and native
RAS calls may themselves block despite Python polling deadlines. These and
phonebook ACL/identity races remain release blockers; no production RAS
recovery guarantee is implied by the CI smoke.
