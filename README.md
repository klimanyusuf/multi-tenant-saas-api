# multi-tenant-saas-api

A FastAPI service showing the parts of a B2B SaaS backend that are easy to get wrong: tenant isolation, token handling, pagination, and webhook security.

## What's covered

- **Authentication:** JWT bearer tokens with pinned algorithm (`alg: none` is rejected), required expiry, and role claims.
- **Authorization:** roles checked in dependencies. A member cannot create projects.
- **Tenant isolation at the data layer.** Every database function takes `tenant_id`. Cross-tenant reads return `404`, the same as a missing record, so IDs cannot be probed.
- **Pagination:** keyset (`after` cursor), not OFFSET. Stable when rows are inserted while a client pages.
- **Webhooks:** HMAC-SHA256 over `timestamp.body`, a 5-minute replay window, constant-time comparison, and idempotent processing keyed on event ID.
- **Versioning:** all routes live under `/v1`.

## Run

```bash
pip install -r requirements.txt
JWT_SECRET=change-me pytest -q
JWT_SECRET=change-me uvicorn saas.main:app --reload
```

## Design decisions

- **Isolation belongs in the data layer.** Route handlers can forget a filter. A repository that cannot run an unscoped query cannot forget it.
- **404 over 403 for other tenants' resources.** A 403 confirms the record exists.
- **Redeliveries return 200.** Payment providers retry on non-2xx, so a duplicate must succeed without re-applying effects.

## Limits

- Users, tenants and roles are issued by a token endpoint that is not included. Production would use an identity provider (OIDC).
- The JWT secret is a symmetric key. Production services should prefer asymmetric keys (RS256 or EdDSA) and rotate them.
- SQLite with a single connection lock. Production would use Postgres with row-level security as a second line of defense.
- Webhook processing records the event but does not apply business effects. The handler would enqueue work in a real system.
