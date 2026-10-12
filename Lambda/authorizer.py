"""
HR Leave Management — API Gateway Lambda authorizer for Entra ID JWTs.

This function is configured as a TOKEN-type Lambda authorizer on the API
Gateway REST API that fronts `lambda_handler.py`. API Gateway invokes it
before every request and forwards the caller's `Authorization: Bearer
<jwt>` header value in `event["authorizationToken"]`.

The authorizer:

  1. Strips the "Bearer " prefix from the header value.
  2. Reads the JWT header's `kid` and looks up the matching public key in
     Entra ID's JWKS document (cached in-process via PyJWKClient).
  3. Verifies signature, `aud`, `iss`, and `exp` using PyJWT.
  4. Returns an IAM policy that Allows `execute-api:Invoke` across the
     whole API stage, or Deny when the token itself is bad.

If Allow is returned, API Gateway forwards the request to the business
handler unchanged.

Authorization caching and the Resource ARN
------------------------------------------
The result of this function is cached for `authorizerResultTtlInSeconds`
(300s in openapi.json), keyed on the `Authorization` header value. On a
cache hit this function is NOT invoked — API Gateway replays the cached
policy and evaluates it against the *new* request's method ARN.

That is why the policy must NOT name a single method. A policy scoped to
`.../GET/employees/EMP001` would be replayed for a subsequent
`POST .../leave-requests` on the same token, fail to match, and return
`403 "User is not authorized to access this resource"` — with no log line
here, because the function never ran. AWS documents the requirement: with
caching enabled the policy must apply to all methods across the API, and
the function must return a wildcard resource.
See https://aws.amazon.com/premiumsupport/knowledge-center/api-gateway-lambda-authorization-errors/

So `_api_wildcard_arn` rewrites the method ARN to `{apiId}/*/*`. The
consequence is that this authorizer answers only "is this a valid token
for this API". Per-object authorization ("may this user touch EMP002?")
cannot live here — it belongs in the business handler, which reads the
caller identity from `event.requestContext.authorizer`.

Caching is safe for the `context` map below: the cache key is the token
value, so a cached entry is only ever replayed for the user that token
was issued to. One user's `upn` can never be served to another.

Deployment
----------
- Runtime         : Python 3.10+
- Handler         : authorizer.lambda_handler
- Dependencies    : PyJWT[crypto] >= 2.8 (bundle in the zip or use a
                    Lambda layer — the stdlib alone cannot validate an
                    RS256 signature). 2.8 is the floor because this module
                    distinguishes PyJWKClientConnectionError.
- Env vars        :
    ENTRA_TENANT_ID  Entra ID tenant GUID
    ENTRA_AUDIENCE   Expected `aud` claim value. This API issues Entra
                     **v2** access tokens, so `aud` is the resource app's
                     bare client-ID GUID — NOT "api://<guid>", which is
                     the v1 shape. Must stay consistent with ISSUER below.
    ENTRA_REQUIRED_SCOPE
                     Delegated scope that must appear in `scp`.
                     Default "leave_api_access", the only scope exposed
                     by the outbound app (agentcore-mcp-obo-leave-mgmt-api).
                     Named explicitly rather than just requiring a
                     non-empty `scp`: the caller should request this scope
                     directly, but `/.default` would grant whatever
                     happens to be consented, so the check must not
                     depend on only one scope existing.
    ENTRA_ALLOWED_CLIENT_IDS
                     Optional comma-separated allowlist of client app IDs
                     permitted to obtain tokens for this API, matched
                     against `azp`. Empty (default) disables the check.

Who is allowed in
-----------------
This API is user-facing only: every call must carry a real end user, so
that per-object authorization downstream has a subject to reason about.
That is enforced by rejecting app-only (daemon / client-credentials)
tokens, which Entra distinguishes by the ABSENCE of `scp` and by
`idtyp == "app"`.

The HR API app currently exposes no App roles, so Entra cannot issue an
app-only token for it at all — these checks are defence in depth against
an App role being added and consented later, in Entra, where no code
review would catch it.

Microsoft's guidance is that authorization must key on the immutable
`tid` + `oid` pair, and explicitly NOT on `upn`, `email`, or
`preferred_username`, which are mutable and admin-controllable. See
https://learn.microsoft.com/en-us/entra/identity-platform/claims-validation
`upn` is forwarded below for logging and display only.

Packaging example
-----------------
    python3 -m pip install --target build "PyJWT[crypto]>=2.6"
    cp authorizer.py build/
    (cd build && zip -r ../authorizer.zip .)
    aws lambda create-function \
        --function-name HREntraJwtAuthorizer \
        --runtime python3.12 \
        --handler authorizer.lambda_handler \
        --zip-file fileb://authorizer.zip \
        --role   arn:aws:iam::<ACCOUNT>:role/<lambda-basic-exec-role> \
        --environment "Variables={ENTRA_TENANT_ID=<tid>,ENTRA_AUDIENCE=<cid>}"

    aws lambda add-permission \
        --function-name HREntraJwtAuthorizer \
        --statement-id apigw-invoke \
        --action lambda:InvokeFunction \
        --principal apigateway.amazonaws.com

The `authorizerUri` in openapi.json must reference this function's ARN.
"""

from __future__ import annotations

import os
from typing import Any, NoReturn

import jwt
from jwt import PyJWKClient, PyJWKClientConnectionError

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

TENANT_ID = os.environ["ENTRA_TENANT_ID"]
# The resource app's bare client-ID GUID. Entra v2 access tokens carry the
# GUID in `aud`; "api://<guid>" is the v1 shape and would never match.
AUDIENCE = os.environ["ENTRA_AUDIENCE"]

# Pinned to the v2 issuer, which commits this authorizer to v2 tokens and so
# to the bare-GUID AUDIENCE above. The resource app must set
# requestedAccessTokenVersion (a.k.a. accessTokenAcceptedVersion) to 2.
ISSUER = f"https://login.microsoftonline.com/{TENANT_ID}/v2.0"
JWKS_URL = f"https://login.microsoftonline.com/{TENANT_ID}/discovery/v2.0/keys"

# The delegated scope this API requires. Bare value as it appears in `scp`,
# without the "api://<guid>/" prefix.
REQUIRED_SCOPE = os.environ.get("ENTRA_REQUIRED_SCOPE", "leave_api_access")

# Client apps allowed to obtain tokens for this API, matched on `azp`. Empty
# means "any client the tenant has consented", which is weaker than it looks:
# a valid audience alone does not prove the call came through our MCP server.
ALLOWED_CLIENT_IDS = frozenset(
    c.strip() for c in os.environ.get("ENTRA_ALLOWED_CLIENT_IDS", "").split(",") if c.strip()
)

# PyJWKClient caches signing keys across warm invocations. Instantiated at
# module load so the cache survives between requests on the same container.
_jwk_client = PyJWKClient(JWKS_URL, cache_keys=True)


# ---------------------------------------------------------------------------
# Policy helpers
# ---------------------------------------------------------------------------


def _api_wildcard_arn(method_arn: str) -> str:
    """Widen a single-method ARN to cover every method on the API.

    methodArn is
        arn:aws:execute-api:{region}:{account}:{apiId}/{stage}/{method}/{path}
    and this returns
        arn:aws:execute-api:{region}:{account}:{apiId}/*/*

    Required because the authorizer result is cached against the token and
    replayed for other methods — see the module docstring. Falls back to the
    input unchanged if the ARN is not in the expected shape, which fails
    closed: an unrecognised ARN yields a policy that matches nothing broader
    than the current request.
    """
    parts = method_arn.split(":", 5)
    if len(parts) < 6:
        return method_arn
    api_id = parts[5].split("/", 1)[0]
    if not api_id:
        return method_arn
    return f"{':'.join(parts[:5])}:{api_id}/*/*"


def _policy(
    effect: str,
    resource: str,
    principal: str,
    context: dict[str, Any] | None = None,
) -> dict:
    doc: dict[str, Any] = {
        "principalId": principal,
        "policyDocument": {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Action": "execute-api:Invoke",
                    "Effect": effect,
                    "Resource": resource,
                }
            ],
        },
    }
    if context:
        # Values arrive at the business Lambda as
        # event.requestContext.authorizer.<key>. Only strings / numbers /
        # booleans survive the round-trip, so coerce to str.
        doc["context"] = {k: str(v) for k, v in context.items()}
    return doc


def _deny(resource: str, reason: str) -> dict:
    """Deny for a defect in the TOKEN itself (expired, wrong aud, bad sig).

    Returned as a policy, so it IS cached for the TTL. That is correct here:
    the verdict is a property of this token and will not change while the
    token is unchanged. A client that refreshes presents a different token,
    hence a different cache key, and is re-evaluated immediately.
    """
    # Log for CloudWatch; API Gateway surfaces a generic 403 to callers.
    print(f"Authorizer DENY: {reason}")
    return _policy("Deny", resource, principal="anonymous")


def _unauthorized(reason: str) -> NoReturn:
    """Reject a request we could not evaluate (transient / unexpected).

    Raising with the exact message "Unauthorized" makes API Gateway return
    401 rather than invoking the backend. Crucially it produces NO policy,
    so nothing is cached: a blip reaching the Entra JWKS endpoint cannot
    lock a valid caller out for the rest of the TTL, which is what would
    happen if these paths returned a Deny policy instead.
    """
    print(f"Authorizer UNAUTHORIZED (nothing cached): {reason}")
    raise Exception("Unauthorized")


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------


def lambda_handler(event: dict, _context: Any) -> dict:
    method_arn = event.get("methodArn", "")
    # Every policy below is API-wide, never method-specific, so that the
    # cached result stays valid for whatever method the caller hits next.
    resource = _api_wildcard_arn(method_arn) if method_arn else "*"
    raw = event.get("authorizationToken", "") or ""

    if not raw:
        return _deny(resource, "missing Authorization header")

    token = raw[7:] if raw.lower().startswith("bearer ") else raw

    try:
        signing_key = _jwk_client.get_signing_key_from_jwt(token).key
        claims = jwt.decode(
            token,
            signing_key,
            algorithms=["RS256"],
            audience=AUDIENCE,
            issuer=ISSUER,
            options={"require": ["exp", "iss", "aud"]},
        )
    except PyJWKClientConnectionError as exc:
        # Could not reach the Entra JWKS endpoint — says nothing about the
        # token. Must precede the PyJWTError branch, which is its ancestor.
        _unauthorized(f"JWKS endpoint unreachable: {exc}")
    except jwt.ExpiredSignatureError:
        return _deny(resource, "token expired")
    except jwt.InvalidAudienceError:
        return _deny(resource, "invalid audience")
    except jwt.InvalidIssuerError:
        return _deny(resource, "invalid issuer")
    except jwt.PyJWTError as exc:
        return _deny(resource, f"jwt error: {exc}")
    except Exception as exc:  # noqa: BLE001
        # Unknown failure: more likely a bug or an environment problem than a
        # property of the token, so refuse without caching a verdict.
        _unauthorized(f"unexpected validation error: {exc}")

    # The token is authentic, unexpired and meant for this API. That says
    # nothing yet about WHAT KIND of caller sent it, or whether they hold the
    # permission this API requires. Those are separate questions.

    # 1. Caller type — an app-only token has no end user behind it, which is
    #    precisely the shared-service-account identity the OBO exchange
    #    upstream exists to avoid. `idtyp` is the direct signal; it is an
    #    optional claim, so absence must not be read as "app".
    if claims.get("idtyp") == "app":
        return _deny(resource, "app-only token (idtyp=app); this API requires an end user")

    # 2. Delegated permission — Entra omits `scp` entirely for app-only and
    #    ID tokens, so an empty set here means "not a delegated user token".
    scopes = set((claims.get("scp") or "").split())
    if not scopes:
        return _deny(resource, "no scp claim; app-only or ID token, not a delegated user token")
    if REQUIRED_SCOPE not in scopes:
        # Reachable with a well-formed user token: `/.default` grants every
        # consented scope, so a caller holding only mcp.invoke arrives here.
        return _deny(
            resource,
            f"scp {sorted(scopes)} does not include required scope {REQUIRED_SCOPE!r}",
        )

    # 3. Actor — which client application obtained this token. A correct
    #    audience only proves the token was minted FOR this API, not that it
    #    came THROUGH our MCP server. v2 uses `azp`; `appid` is the v1 name.
    if ALLOWED_CLIENT_IDS:
        azp = claims.get("azp") or claims.get("appid") or ""
        if azp not in ALLOWED_CLIENT_IDS:
            return _deny(resource, f"client app {azp!r} is not allowlisted")

    # 4. Subject — no placeholder principal. A token that identifies nobody
    #    must not produce an Allow.
    oid = claims.get("oid")
    if not oid:
        return _deny(resource, "no oid claim; cannot identify the caller")

    caller_context = {
        # AUTHORIZATION KEY: use tid + oid downstream, never upn. Both are
        # immutable for the life of the principal.
        "oid": oid,
        "tid": claims.get("tid", ""),
        # DISPLAY / LOGGING ONLY — mutable and admin-controllable, so unsafe
        # as an authorization key even though upn looks like a natural one.
        "upn": claims.get("upn") or claims.get("preferred_username", ""),
        "email": claims.get("email", ""),
    }
    return _policy("Allow", resource, principal=oid, context=caller_context)
