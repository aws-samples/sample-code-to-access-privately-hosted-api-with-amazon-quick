"""
HR MCP Server - Hosting HR tools on Amazon Bedrock AgentCore Runtime
with per-user On-Behalf-Of (OBO) outbound authentication.

Workflow:
    Amazon Quick -> MCP Connector (OAuth/Entra, user identity)
      -> AgentCore Runtime (hosts this server; inbound Entra JWT authorizer)
         -> API Gateway (Lambda authorizer validates Entra JWT: aud=api://<id>, iss=.../v2.0, reads upn/oid)
            -> Lambda (HR Leave Management API)

This server provides HR leave-management tools that proxy to the HR REST API
(API Gateway). The API decides what each caller may do from their identity.
Unlike a static-token demo, EACH outbound call carries a per-user token obtained
via AgentCore Identity OBO token exchange (RFC 8693 / Microsoft JWT_AUTHORIZATION_GRANT),
so the downstream Lambda authorizer sees the REAL end user's identity (upn/oid).

Environment variables:
  HR_API_BASE_URL       - API Gateway invoke URL (defaults to the Prod stage below)
  ENTRA_PROVIDER_NAME   - AgentCore Identity credential provider name (default: entra-outbound)
  DOWNSTREAM_API_SCOPE  - Entra scope that yields aud=api://<DOWNSTREAM_API_CLIENT_ID>
                          (default shown below; must match the Lambda authorizer's AUDIENCE)

Prereqs (one-time infra):
  - AgentCore Identity OAuth2 credential provider (MicrosoftOAuth2) named ENTRA_PROVIDER_NAME
  - Runtime deployed with inbound Entra JWT authorizer + Authorization header allowlisted
  - Execution/service-linked role granted GetWorkloadAccessTokenForJWT + GetResourceOauth2Token

SDK: pip install mcp bedrock-agentcore httpx pyjwt
"""

import json
import logging
import os
from typing import Literal
from urllib.parse import quote, urlencode

import httpx
import jwt  # PyJWT — READ-only claim decode (Runtime already validated the token)
import uvicorn
from mcp.server.fastmcp import FastMCP
from mcp.server.fastmcp.exceptions import ToolError

from bedrock_agentcore.identity.auth import requires_access_token
from bedrock_agentcore.runtime import BedrockAgentCoreContext
from bedrock_agentcore.runtime.models import (
    ACCESS_TOKEN_HEADER,
    OAUTH2_CALLBACK_URL_HEADER,
)

logger = logging.getLogger("hr_mcp_server")
logging.basicConfig(level=logging.INFO)

# Initialize FastMCP server (required config for AgentCore Runtime)
mcp = FastMCP(host="0.0.0.0", stateless_http=True)

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
API_BASE_URL = os.environ.get("HR_API_BASE_URL")
ENTRA_PROVIDER_NAME = os.environ.get("ENTRA_PROVIDER_NAME")
DOWNSTREAM_API_SCOPE = os.environ.get("DOWNSTREAM_API_SCOPE")

# Shared async client for connection pooling. NOTE: no static Authorization
# header here — auth is attached PER REQUEST with the per-user OBO token.
client = httpx.AsyncClient(
    base_url=API_BASE_URL,
    headers={"Content-Type": "application/json"},
    timeout=10.0,
)


# ---------------------------------------------------------------------------
# AgentCore Identity plumbing
#
# Runtime mints a workload access token that is BOUND TO THE AUTHENTICATED USER
# (the GetWorkloadAccessTokenForJWT equivalent) and injects it into each request
# as the `WorkloadAccessToken` header. @requires_access_token reads it from a
# ContextVar, and the SDK only populates that ContextVar inside
# BedrockAgentCoreApp / the A2A and AG-UI adapters — a plain FastMCP app has no
# such middleware. Without this, the SDK silently falls back to its LOCAL-DEV
# path (CreateWorkloadIdentity + GetWorkloadAccessToken with a random user id),
# producing a token with no inbound subject, and the OBO exchange fails with
#   ValidationException: Inbound token required to perform token exchange.
#
# Pure-ASGI (not BaseHTTPMiddleware) so the ContextVar is set in the same task
# that runs the tool, and so non-HTTP scopes (lifespan) pass straight through.
# ---------------------------------------------------------------------------
# The SDK constant is the documented name. Runtime has also been observed
# sending the token under prefixed aliases, so accept any of them.
_WORKLOAD_TOKEN_HEADERS = (
    ACCESS_TOKEN_HEADER.lower().encode(),
    b"x-amzn-bedrock-agentcore-runtime-workload-accesstoken",
    b"x-amz-bedrock-agentcore-runtime-workload-accesstoken",
    b"x-amzn-bedrock-agentcore-identity-wat",
    b"x-amz-bedrock-agentcore-identity-wat",
)
_CALLBACK_URL_HEADER = OAUTH2_CALLBACK_URL_HEADER.lower().encode()


class AgentCoreIdentityMiddleware:
    """Bridge Runtime's identity headers into the AgentCore SDK's ContextVars."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http":
            headers = scope.get("headers") or []
            by_name = {name.lower(): value for name, value in headers}

            # Prefer the documented header name; fall back to observed aliases.
            workload_token = next(
                (by_name[h] for h in _WORKLOAD_TOKEN_HEADERS if h in by_name), None
            )
            have_workload_token = workload_token is not None
            if have_workload_token:
                BedrockAgentCoreContext.set_workload_access_token(workload_token.decode())

            callback_url = by_name.get(_CALLBACK_URL_HEADER)
            if callback_url is not None:
                BedrockAgentCoreContext.set_oauth2_callback_url(callback_url.decode())

            # Only an authenticated caller should carry a workload token. The
            # platform's ~2s health probes arrive with no Authorization header,
            # so warning on those would bury the real signal in log noise.
            if not have_workload_token and b"authorization" in by_name:
                # Header names only — never values (they are credentials).
                logger.warning(
                    "no %s header on this authenticated request; OBO token "
                    "exchange will fail. headers seen: %s",
                    ACCESS_TOKEN_HEADER,
                    sorted(name.decode("latin-1") for name, _ in headers),
                )
        await self.app(scope, receive, send)


# ---------------------------------------------------------------------------
# Claims logging (verification aid)
# ---------------------------------------------------------------------------
def _log_user_claims(where: str) -> None:
    """
    Decode the inbound Entra JWT (WITHOUT re-validating — Runtime already did)
    and log upn/oid/tid so you can confirm the REAL end user is propagating.
    Requires the Runtime to allowlist the Authorization header
    (requestHeaderConfiguration). Best-effort: never raises.
    """
    try:
        ctx = mcp.get_context()
        request = getattr(ctx, "request_context", None)
        headers = {}
        if request is not None:
            # FastMCP exposes the underlying Starlette request headers here;
            # exact attribute can vary by SDK version, so guard access.
            raw_req = getattr(request, "request", None)
            headers = dict(getattr(raw_req, "headers", {}) or {})
        auth = headers.get("authorization") or headers.get("Authorization") or ""
        if not auth:
            logger.info("[%s] no Authorization header visible (check header allowlist)", where)
            return
        token = auth[7:] if auth.lower().startswith("bearer ") else auth
        claims = jwt.decode(token, options={"verify_signature": False})
        logger.info(
            "[%s] caller upn=%s oid=%s tid=%s aud=%s",
            where,
            claims.get("upn") or claims.get("preferred_username"),
            claims.get("oid"),
            claims.get("tid"),
            claims.get("aud"),
        )
    except Exception as exc:  # noqa: BLE001 — logging must never break a tool
        logger.info("[%s] could not decode inbound claims: %s", where, exc)


# ---------------------------------------------------------------------------
# Core API call — per-request OBO token
# ---------------------------------------------------------------------------
@requires_access_token(
    provider_name=ENTRA_PROVIDER_NAME,
    scopes=[DOWNSTREAM_API_SCOPE],
    auth_flow="ON_BEHALF_OF_TOKEN_EXCHANGE",  # OBO — preserves the end user (populates upn downstream)
)
async def _call_api(
    method: str, path: str, body: dict | None = None, *, access_token: str
) -> str:
    """Call the HR API with a per-user OBO token; return the response body as JSON string.

    The `access_token` kwarg is injected by AgentCore Identity — it is a
    downstream-scoped Entra token carrying the real user's identity.

    Raises:
        ToolError: on transport errors or non-2xx HTTP responses, surfaced to
            the model as an is_error result so it can recover or report.
    """
    try:
        response = await client.request(
            method,
            path,
            json=body,
            headers={"Authorization": f"Bearer {access_token}"},  # per-user OBO token
        )
        response.raise_for_status()
    except httpx.HTTPStatusError as e:
        raise ToolError(
            f"HR API returned {e.response.status_code}: {e.response.text}"
        ) from e
    except httpx.RequestError as e:
        raise ToolError(f"HR API request failed: {e}") from e

    try:
        return json.dumps(response.json(), indent=2)
    except ValueError:
        # Non-JSON success response - pass through raw text
        return response.text


# ---------------------------------------------------------------------------
# Tools
#
# Every tool goes through the single OBO-decorated _call_api above, so each call
# carries the signed-in user's own token. WHO the caller is comes from that
# token on the API side, never from a tool argument: there is deliberately no
# "as employee X" parameter on create_leave_request, and tools that default to
# "me" let the API resolve the caller itself.
#
# Descriptions state the role a tool needs. tools/list is the same for every
# user, so the model cannot be shown a per-user list; saying "HR only" up front
# saves it a wasted call. The API enforces the rule regardless.
# ---------------------------------------------------------------------------
def _seg(value: str) -> str:
    """Encode a model-supplied value as exactly ONE URL path segment.

    Stops a value like "EMP001/leave-balance" or "../me" from re-routing the
    request. The API authorizes every call anyway; this keeps the request the
    model asked for the same as the request that is sent.
    """
    return quote(value.strip(), safe="")


def _query(**params: str | None) -> str:
    present = {k: v for k, v in params.items() if v}
    return f"?{urlencode(present)}" if present else ""


async def _set_leave_status(request_id: str, status: str, comment: str | None) -> str:
    body = {"status": status}
    if comment:
        body["comment"] = comment
    return await _call_api("PATCH", f"/leave-requests/{_seg(request_id)}", body)


@mcp.tool()
async def whoami() -> str:
    """Show who you are signed in as: employee ID, name, department, leave
    balance, and whether you are HR, with what that allows you to do.

    Call this when you need the user's own employee ID instead of asking them.
    """
    _log_user_claims("whoami")
    return await _call_api("GET", "/me")


@mcp.tool()
async def get_employee_info(employee_id: str = "me") -> str:
    """Get an employee's profile: name, department, email, HR flag, leave
    balance, and counts of leave requests.

    Employees can view only their own record. HR can view anyone's.

    Args:
        employee_id: Employee ID such as EMP001. Defaults to "me", the signed-in user.
    """
    _log_user_claims("get_employee_info")
    return await _call_api("GET", f"/employees/{_seg(employee_id)}")


@mcp.tool()
async def check_leave_balance(employee_id: str = "me") -> str:
    """Check a leave balance: days available now, days tied up in pending
    requests, and days left if every pending request is approved.

    Employees can check only their own balance. HR can check anyone's.

    Args:
        employee_id: Employee ID such as EMP001. Defaults to "me", the signed-in user.
    """
    _log_user_claims("check_leave_balance")
    return await _call_api("GET", f"/employees/{_seg(employee_id)}/leave-balance")


@mcp.tool()
async def create_leave_request(
    start_date: str,
    end_date: str,
    leave_type: Literal["vacation", "sick", "personal"],
    note: str | None = None,
) -> str:
    """Request leave for YOURSELF, the signed-in user. Leave cannot be requested
    on someone else's behalf.

    Working days (Mon-Fri) are counted, so a Friday-to-Monday request uses 2
    days. The request starts as pending and the balance is only deducted when
    HR approves it. Sick leave does not use the balance. Fails if the dates
    overlap one of your pending or approved requests, or exceed your balance.

    Args:
        start_date: First day of leave, YYYY-MM-DD.
        end_date: Last day of leave, YYYY-MM-DD, inclusive.
        leave_type: vacation, sick, or personal.
        note: Optional short reason shown to HR.
    """
    _log_user_claims("create_leave_request")
    body = {"start_date": start_date, "end_date": end_date, "leave_type": leave_type}
    if note:
        body["note"] = note
    # "me": the API books leave for the token's user whatever id is in the path.
    return await _call_api("POST", "/employees/me/leave-requests", body)


@mcp.tool()
async def list_leave_requests(
    status: Literal["pending", "approved", "rejected", "cancelled", "all"] = "all",
    employee_id: str | None = None,
) -> str:
    """List leave requests. Employees see only their own; HR sees everyone's.

    For HR, status="pending" is the approval queue. Each request includes
    can_decide and can_cancel, saying whether YOU may approve/reject or cancel
    it, so use those to decide what to offer the user.

    Args:
        status: Filter by status. Defaults to all.
        employee_id: HR only: limit to one employee, e.g. EMP003. Omit to list
            everyone's (HR) or your own (everyone else).
    """
    _log_user_claims("list_leave_requests")
    return await _call_api("GET", "/leave-requests" + _query(status=status, employee_id=employee_id))


@mcp.tool()
async def approve_leave_request(request_id: str, comment: str | None = None) -> str:
    """HR only. Approve a pending leave request. You cannot approve your own
    request; another HR person must.

    Deducts the request's working days from the employee's balance (sick leave
    excepted). Fails if the balance is no longer enough.

    Args:
        request_id: Leave request ID such as LR001.
        comment: Optional note to the employee.
    """
    _log_user_claims("approve_leave_request")
    return await _set_leave_status(request_id, "approved", comment)


@mcp.tool()
async def reject_leave_request(request_id: str, comment: str | None = None) -> str:
    """HR only. Reject a pending leave request. You cannot reject your own
    request. The balance is not changed, and rejection is final.

    Args:
        request_id: Leave request ID such as LR001.
        comment: Optional reason given to the employee.
    """
    _log_user_claims("reject_leave_request")
    return await _set_leave_status(request_id, "rejected", comment)


@mcp.tool()
async def cancel_leave_request(request_id: str, reason: str | None = None) -> str:
    """Cancel one of YOUR leave requests, pending or already approved. HR can
    cancel anyone's. Cancelling an approved request refunds the days.

    Args:
        request_id: Leave request ID such as LR001.
        reason: Optional reason for cancelling.
    """
    _log_user_claims("cancel_leave_request")
    return await _set_leave_status(request_id, "cancelled", reason)


@mcp.tool()
async def list_employees(department: str | None = None) -> str:
    """HR only. List all employees with their IDs, departments, and balances.

    Args:
        department: Optional department filter, e.g. Engineering.
    """
    _log_user_claims("list_employees")
    return await _call_api("GET", "/employees" + _query(department=department))


@mcp.tool()
async def update_employee_record(
    employee_id: str,
    field: Literal["department", "email"],
    value: str,
) -> str:
    """HR only. Update an employee's department or contact email.

    Changing email updates the displayed contact address only; it does not
    change how that person signs in.

    Args:
        employee_id: Employee ID such as EMP001.
        field: department or email.
        value: The new value.
    """
    _log_user_claims("update_employee_record")
    return await _call_api(
        "PATCH", f"/employees/{_seg(employee_id)}", {"field": field, "value": value}
    )


@mcp.tool()
async def adjust_leave_balance(employee_id: str, delta: int, reason: str) -> str:
    """HR only. Add or remove days from an employee's leave balance, e.g. an
    annual grant, carry-over, or correction. You cannot adjust your own balance.

    Args:
        employee_id: Employee ID such as EMP001.
        delta: Whole days to add (positive) or remove (negative), e.g. 5 or -2.
        reason: Why, recorded in the audit trail.
    """
    _log_user_claims("adjust_leave_balance")
    return await _call_api(
        "POST",
        f"/employees/{_seg(employee_id)}/leave-adjustments",
        {"delta": delta, "reason": reason},
    )


# ---------------------------------------------------------------------------
# Server entry point — 0.0.0.0:8000/mcp streamable-HTTP (AgentCore Runtime)
#
# Built explicitly instead of mcp.run(transport="streamable-http") so the
# identity middleware can wrap the ASGI app. mcp.run() gives no hook for it.
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    app = AgentCoreIdentityMiddleware(mcp.streamable_http_app())
    uvicorn.run(
        app,
        host=mcp.settings.host,
        port=mcp.settings.port,
        log_level=mcp.settings.log_level.lower(),
    )
