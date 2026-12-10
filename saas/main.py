import os

import jwt
from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request
from pydantic import BaseModel, Field

from .db import Database
from .security import Principal, WebhookRejected, verify_token, verify_webhook

JWT_SECRET = os.getenv("JWT_SECRET", "dev-only-change-me")
WEBHOOK_SECRET = os.getenv("WEBHOOK_SECRET", "dev-webhook-secret")

db = Database(os.getenv("SAAS_DB", "saas.db"))
app = FastAPI(title="Multi-tenant SaaS API", version="1.0.0")


def current_principal(authorization: str = Header(default="")) -> Principal:
    if not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="missing bearer token")
    try:
        return verify_token(JWT_SECRET, authorization.removeprefix("Bearer "))
    except jwt.PyJWTError:
        raise HTTPException(status_code=401, detail="invalid or expired token")


def require_admin(p: Principal = Depends(current_principal)) -> Principal:
    if p.role != "admin":
        raise HTTPException(status_code=403, detail="admin role required")
    return p


class ProjectIn(BaseModel):
    name: str = Field(min_length=1, max_length=120)


@app.post("/v1/projects", status_code=201)
def create_project(body: ProjectIn, p: Principal = Depends(require_admin)) -> dict:
    return db.create_project(p.tenant_id, body.name)


@app.get("/v1/projects")
def list_projects(after: int = Query(default=0, ge=0), limit: int = Query(default=20, ge=1, le=100),
                  p: Principal = Depends(current_principal)) -> dict:
    items = db.list_projects(p.tenant_id, after, limit)
    next_cursor = items[-1]["id"] if len(items) == limit else None
    return {"items": items, "next_cursor": next_cursor}


@app.get("/v1/projects/{project_id}")
def get_project(project_id: int, p: Principal = Depends(current_principal)) -> dict:
    # Another tenant's project looks exactly like a missing one: no existence leak.
    row = db.get_project(p.tenant_id, project_id)
    if row is None:
        raise HTTPException(status_code=404, detail="project not found")
    return row


@app.post("/v1/webhooks/payments", status_code=200)
async def payments_webhook(request: Request, x_signature: str = Header(default="")) -> dict:
    body = await request.body()
    try:
        verify_webhook(WEBHOOK_SECRET, body, x_signature)
    except WebhookRejected as e:
        raise HTTPException(status_code=401, detail=str(e))
    event = await request.json()
    fresh = db.record_webhook(event["id"], event["tenant_id"], event)
    return {"received": True, "duplicate": not fresh}
