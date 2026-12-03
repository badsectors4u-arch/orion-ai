# Roles (each role is a strict subset of the one above)

| Permission | Admin | Security Analyst | Viewer / Auditor |
|---|:-:|:-:|:-:|
| View dashboard, scans, findings, assets, network map, reports | yes | yes | yes |
| Read the audit log | yes | yes | yes |
| Run / cancel scans, manage targets, triage findings, create reports | yes | yes | no |
| Add targets and confirm authorization | yes | yes | no |
| Approve / reject / revoke targets, manage users, settings, agents | yes | no | no |

Enforced on the backend (`require_permission`) for every endpoint. Changing a role or
deactivating a user takes effect immediately (old tokens are revoked).
