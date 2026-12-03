# Target registry and the authorization gate

**Rule: nothing is scanned unless an approved, unexpired target covers it.** The default answer is NO.

## Adding a target (`POST /api/targets`, Analyst or Admin)
- **Network**: an IPv4 address or CIDR (`192.168.1.15`, `192.168.1.0/24`). **Web**: a URL or hostname;
  only the host is kept (path, scheme and port are ignored); optionally "include subdomains".
- The user must tick **"I am authorized to test this target"**. Orion stores who confirmed, when, the exact
  statement text (versioned) and a note. Public targets need a note of 15+ characters (contract / ticket reference).
- Never allowed: loopback, link-local and cloud-metadata (169.254.x.x), multicast, reserved, `localhost`,
  `metadata.google.internal`, wildcards, IPv6 (for now).
- Size limits: internal networks up to a /16, public ranges up to a /24.

## Who approves what
| Target | Created by Analyst | Created by Admin |
|---|---|---|
| Internal (10/8, 172.16/12, 192.168/16, `.local`, `.corp`, single-label names) | approved on the recorded attestation | approved |
| Public (anything else) | **pending** until an Admin approves | approved |

Approval lasts 180 days by default (Admin can choose 1-365). After that the target shows as `expired`
and must be re-authorized. An Admin can reject (pending) or revoke (approved) at any time, with a reason;
only an Admin can re-authorize a revoked or rejected target.

## Checking a scan (`POST /api/targets/check-scope`)
`{kind, value}` -> `{allowed, reason, target_id, normalized}`. The New Scan window calls this before enabling Start.
A request is allowed only if it lies entirely inside an approved target (a /25 inside an approved /24 is fine; a /16
around an approved /24 is not). A hostname is never assumed to be inside an IP range.

## For the scan engine (step 6)
1. Call `gate.authorize_scan(db, org_id, kind, value)` when the scan is created AND again right before it runs.
2. For hostnames, resolve at run time and pass the addresses to `scope.check_resolved(scope_class, addresses)`;
   refuse if it returns a reason (stops DNS rebinding to internal or metadata addresses).
3. Record the `target_id` on the scan so every scan is traceable to an authorization.
