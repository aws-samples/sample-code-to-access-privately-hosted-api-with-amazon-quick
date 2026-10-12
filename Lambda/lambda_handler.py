"""
HR Leave Management — AWS Lambda handler (single-file, no framework).

Fronted by an API Gateway REST API with proxy integration. Each route maps to
exactly one entry in the ROUTES table below. API Gateway validates the Entra ID
JWT via the custom authorizer in authorizer.py, so this handler does NOT verify
tokens itself.

What this file is for
---------------------
This is the **authorization boundary**. The authorizer answers only "is this a
valid user token for this API"; it cannot answer "may this user touch EMP002?",
because its result is cached against the token and replayed across methods,
which forces its policy to be API-wide (see authorizer.py). Every per-object
decision therefore lives here.

The caller comes from `event.requestContext.authorizer`, which the authorizer
filled in from validated claims. It is NEVER taken from the request body or the
path. That distinction is the point: an MCP client is driven by a language
model, and a model's arguments are attacker-influenced via prompt injection.
`employee_id` in a path is a *claim by the caller*; the claims in the authorizer
context are *facts established by Entra*.

What follows from that:
  - `/employees/me/...` resolves to the caller, server-side.
  - Creating a leave request ignores the path's employee_id and always acts on
    the caller. There is no argument a prompt could use to act as somebody else.
  - Reading someone else's record or leave requests requires HR.
  - Editing an employee record, adjusting a balance, and approving or rejecting
    leave all require HR. HR may never decide their own request or adjust
    their own balance — separation of duties, enforced here, not in the prompt.
  - Cancelling a leave request is for its owner (or HR).

Roles
-----
`is_hr` is a real bool on the employee record — `True`, not the string `"yes"`.
With a string, the natural check `if rec["is_hr"]:` is also true for `"no"`, so a
typo in seed data would silently grant HR rights while the code still read as
correct.

Authentication comes from the token; authorization comes from this table.
Whether someone is HR is a business fact this API owns. If `is_hr` arrived as a
token claim or group membership, whoever administers the IdP would control HR
access to this data. Note too that the token reaching this API is the
OBO-exchanged one, minted for the downstream API app, so app roles assigned on
the inbound app would not even appear in it.

Identity mapping
----------------
Each record carries two addresses, deliberately separate:

  entra_email   the identity key. Never edited through this API.
  email         a display attribute. HR may change it.

They start out identical, which looks redundant until you notice `email` is in
ALLOWED_UPDATE_FIELDS. If the identity key were the editable field, HR
correcting somebody's display address would lock them out of their own record.

A caller is resolved by matching the token's `email`, then `upn`, against
`entra_email`. No match is a 403 that names the claims it saw, so the first
request tells you what your tokens actually carry.

Production note: Microsoft's guidance is to key authorization on the immutable
`tid` + `oid` pair, not on `upn` / `email`, which are mutable and
admin-controllable — https://learn.microsoft.com/en-us/entra/identity-platform/claims-validation
Matching on address is a demo convenience. The risk it accepts is that an admin
who renames a user to an address this table already maps hands them someone
else's record. To harden it, put each user's `oid` in the record and match on
that instead; the 403 below prints the `oid` so you can copy it straight out.

Deployment
----------
- Runtime         : Python 3.10+
- Handler         : lambda_handler.lambda_handler
- No dependencies : only the Python standard library
- No env vars
- Package         : zip this single file (no requirements.txt needed)

Event format
------------
API Gateway REST API v1 proxy event. Keys used:
    event["httpMethod"]                    e.g. "POST"
    event["resource"]                      path template
    event["pathParameters"]                e.g. {"employee_id": "EMP001"}
    event["queryStringParameters"]         e.g. {"status": "pending"}
    event["body"]                          raw JSON string or None
    event["requestContext"]["authorizer"]  {"oid","tid","upn","email"}

Data
----
Mock in-memory dicts; data resets on every Lambda cold start. The seeded leave
requests exist so an approval queue is never empty in a demo. Swap for
DynamoDB / RDS in production, and note the id counters here are process-local
and would collide across concurrent instances.
"""

from __future__ import annotations

import json
from datetime import date, datetime, timedelta, timezone
from typing import Any, Callable

# ---------------------------------------------------------------------------
# Mock data store
#
# These are the Microsoft 365 developer-tenant demo users. Replace
# contoso.onmicrosoft.com with your own tenant domain (and EMP002 with your
# HR test user) so the API reports the name you actually signed in as. Departments and
# balances are OUR data, not read from Entra.
#
# Several tenant users (Lynne Robbins, Miriam Graham, Nestor Wilke, Patti
# Fernandez) are deliberately absent: signing in as one of them demonstrates the
# fail-closed 403 rather than a silent fallback.
# ---------------------------------------------------------------------------

EMPLOYEES: dict[str, dict[str, Any]] = {
    "EMP001": {
        "name": "Adele Vance",
        "department": "Engineering",
        "email": "AdeleV@contoso.onmicrosoft.com",
        "entra_email": "AdeleV@contoso.onmicrosoft.com",
        "is_hr": False,
        "leave_balance": 15,
    },
    "EMP002": {
        "name": "HR Admin",
        "department": "People",
        "email": "hradmin@contoso.onmicrosoft.com",
        "entra_email": "hradmin@contoso.onmicrosoft.com",
        "is_hr": True,
        "leave_balance": 20,
    },
    "EMP003": {
        "name": "Alex Wilber",
        "department": "Engineering",
        "email": "AlexW@contoso.onmicrosoft.com",
        "entra_email": "AlexW@contoso.onmicrosoft.com",
        "is_hr": False,
        "leave_balance": 12,
    },
    "EMP004": {
        "name": "Diego Siciliani",
        "department": "Engineering",
        "email": "DiegoS@contoso.onmicrosoft.com",
        "entra_email": "DiegoS@contoso.onmicrosoft.com",
        "is_hr": False,
        "leave_balance": 18,
    },
    "EMP005": {
        "name": "Grady Archie",
        "department": "Engineering",
        "email": "GradyA@contoso.onmicrosoft.com",
        "entra_email": "GradyA@contoso.onmicrosoft.com",
        "is_hr": False,
        "leave_balance": 22,
    },
    "EMP006": {
        "name": "Henrietta Mueller",
        "department": "Sales",
        "email": "HenriettaM@contoso.onmicrosoft.com",
        "entra_email": "HenriettaM@contoso.onmicrosoft.com",
        "is_hr": False,
        "leave_balance": 9,
    },
    "EMP007": {
        "name": "Isaiah Langer",
        "department": "Sales",
        "email": "IsaiahL@contoso.onmicrosoft.com",
        "entra_email": "IsaiahL@contoso.onmicrosoft.com",
        "is_hr": False,
        "leave_balance": 16,
    },
    "EMP008": {
        "name": "Johanna Lorenz",
        "department": "Sales",
        "email": "JohannaL@contoso.onmicrosoft.com",
        "entra_email": "JohannaL@contoso.onmicrosoft.com",
        "is_hr": False,
        "leave_balance": 25,
    },
    "EMP009": {
        "name": "Joni Sherman",
        "department": "Finance",
        "email": "JoniS@contoso.onmicrosoft.com",
        "entra_email": "JoniS@contoso.onmicrosoft.com",
        "is_hr": False,
        "leave_balance": 11,
    },
    "EMP010": {
        "name": "Lee Gu",
        "department": "Finance",
        "email": "LeeG@contoso.onmicrosoft.com",
        "entra_email": "LeeG@contoso.onmicrosoft.com",
        "is_hr": False,
        "leave_balance": 30,
    },
    "EMP011": {
        "name": "Lidia Holloway",
        "department": "Operations",
        "email": "LidiaH@contoso.onmicrosoft.com",
        "entra_email": "LidiaH@contoso.onmicrosoft.com",
        "is_hr": False,
        "leave_balance": 17,
    },
    "EMP012": {
        "name": "Megan Bowen",
        "department": "People",
        "email": "MeganB@contoso.onmicrosoft.com",
        "entra_email": "MeganB@contoso.onmicrosoft.com",
        "is_hr": True,
        "leave_balance": 21,
    },
}

# Seeded so an approval queue is never empty on a cold start. The schema is
# already approval-ready (days / decided_by / decided_at / decision_comment) so
# the decision endpoint lands as pure new code with no data migration.
# EMP002 (Div, HR) has a pending request on purpose: HR cannot decide their own,
# so it demonstrates separation of duties against the other HR user.
LEAVE_REQUESTS: list[dict[str, Any]] = [
    {
        "request_id": "LR001",
        "employee_id": "EMP001",
        "start_date": "2026-10-05",
        "end_date": "2026-10-09",
        "leave_type": "vacation",
        "days": 5,
        "note": "Family trip",
        "status": "pending",
        "created_at": "2026-09-14T09:12:00+00:00",
        "decided_by": None,
        "decided_at": None,
        "decision_comment": None,
    },
    {
        "request_id": "LR002",
        "employee_id": "EMP003",
        "start_date": "2026-10-07",
        "end_date": "2026-10-08",
        "leave_type": "personal",
        "days": 2,
        "note": None,
        "status": "pending",
        "created_at": "2026-09-15T14:02:00+00:00",
        "decided_by": None,
        "decided_at": None,
        "decision_comment": None,
    },
    {
        "request_id": "LR003",
        "employee_id": "EMP006",
        "start_date": "2026-09-02",
        "end_date": "2026-09-04",
        "leave_type": "sick",
        "days": 3,
        "note": "Flu",
        "status": "approved",
        "created_at": "2026-09-01T08:30:00+00:00",
        "decided_by": "EMP012",
        "decided_at": "2026-09-01T11:05:00+00:00",
        "decision_comment": "Get well soon",
    },
    {
        "request_id": "LR004",
        "employee_id": "EMP007",
        "start_date": "2026-12-22",
        "end_date": "2026-12-31",
        "leave_type": "vacation",
        "days": 8,
        "note": "Year end",
        "status": "pending",
        "created_at": "2026-09-18T16:44:00+00:00",
        "decided_by": None,
        "decided_at": None,
        "decision_comment": None,
    },
    {
        "request_id": "LR005",
        "employee_id": "EMP009",
        "start_date": "2026-09-10",
        "end_date": "2026-09-11",
        "leave_type": "personal",
        "days": 2,
        "note": None,
        "status": "rejected",
        "created_at": "2026-09-02T10:00:00+00:00",
        "decided_by": "EMP002",
        "decided_at": "2026-09-03T09:15:00+00:00",
        "decision_comment": "Quarter close, please re-book for October",
    },
    {
        "request_id": "LR006",
        "employee_id": "EMP002",
        "start_date": "2026-11-02",
        "end_date": "2026-11-06",
        "leave_type": "vacation",
        "days": 5,
        "note": "Conference",
        "status": "pending",
        "created_at": "2026-09-19T11:20:00+00:00",
        "decided_by": None,
        "decided_at": None,
        "decision_comment": None,
    },
]

# Audit trail for HR balance adjustments.
BALANCE_ADJUSTMENTS: list[dict[str, Any]] = []

# HR may edit these. `entra_email` is deliberately NOT here — see the module
# docstring on why the identity key must not be editable.
ALLOWED_UPDATE_FIELDS = {"department", "email"}
ALLOWED_LEAVE_TYPES = {"vacation", "sick", "personal"}
LEAVE_STATUSES = {"pending", "approved", "rejected", "cancelled"}
# Statuses that still hold the dates (so block overlaps) and can be cancelled.
OPEN_STATUSES = {"pending", "approved"}

# Leave types that do not draw down the annual balance.
NON_DEDUCTIBLE_LEAVE_TYPES = {"sick"}


# ---------------------------------------------------------------------------
# Errors
#
# Handlers raise; one place maps to a status code. Keeps each authorization
# check a single readable line instead of an early-return ladder.
# ---------------------------------------------------------------------------


class ApiError(Exception):
    def __init__(self, status: int, detail: str, **extra: Any) -> None:
        super().__init__(detail)
        self.status = status
        self.detail = detail
        self.extra = extra


def _bad_request(detail: str, **extra: Any) -> ApiError:
    return ApiError(400, detail, **extra)


def _forbidden(detail: str, **extra: Any) -> ApiError:
    return ApiError(403, detail, **extra)


def _not_found(detail: str, **extra: Any) -> ApiError:
    return ApiError(404, detail, **extra)


def _conflict(detail: str, **extra: Any) -> ApiError:
    return ApiError(409, detail, **extra)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _next_id(prefix: str, existing: list[dict], key: str, width: int) -> str:
    """Next id from the highest existing one.

    Process-local, so two concurrent Lambda instances can mint the same id.
    Fine for an in-memory demo; a real store would use a sequence or a UUID.
    """
    highest = 0
    for item in existing:
        raw = str(item.get(key, ""))[len(prefix):]
        if raw.isdigit():
            highest = max(highest, int(raw))
    return f"{prefix}{highest + 1:0{width}d}"


def _parse_date(value: Any, field: str) -> date:
    if not isinstance(value, str):
        raise _bad_request(f"{field} must be a string in YYYY-MM-DD format")
    try:
        return date.fromisoformat(value)
    except ValueError:
        raise _bad_request(
            f"{field} must be a valid date in YYYY-MM-DD format, got {value!r}"
        )


def _business_days(start: date, end: date) -> int:
    """Count Mon-Fri days inclusive. Public holidays are out of scope."""
    return sum(
        1
        for offset in range((end - start).days + 1)
        if (start + timedelta(days=offset)).weekday() < 5
    )


def _overlaps(a_start: date, a_end: date, b_start: str, b_end: str) -> bool:
    return not (
        a_end < date.fromisoformat(b_start) or a_start > date.fromisoformat(b_end)
    )


def _employee(employee_id: str) -> dict[str, Any]:
    record = EMPLOYEES.get(employee_id)
    if record is None:
        raise _not_found(f"Employee {employee_id} not found")
    return record


def _find_request(request_id: str) -> dict[str, Any]:
    for req in LEAVE_REQUESTS:
        if req["request_id"] == request_id:
            return req
    raise _not_found(f"Leave request {request_id} not found")


def _public(employee_id: str) -> dict[str, Any]:
    """Employee fields safe to return. Omits entra_email."""
    e = _employee(employee_id)
    return {
        "employee_id": employee_id,
        "name": e["name"],
        "department": e["department"],
        "email": e["email"],
        "is_hr": e["is_hr"],
        "leave_balance": e["leave_balance"],
    }


# ---------------------------------------------------------------------------
# Caller resolution — identity comes from the authorizer, never the request
# ---------------------------------------------------------------------------


def _build_email_index() -> dict[str, str]:
    """Reverse index over entra_email, built once per cold start.

    Warns on a duplicate rather than letting the last write win silently — a
    copy-pasted address would otherwise resolve two people to one record.
    """
    index: dict[str, str] = {}
    for employee_id, rec in EMPLOYEES.items():
        addr = (rec.get("entra_email") or "").strip().lower()
        if not addr:
            continue
        if addr in index:
            print(f"WARNING: entra_email {addr} is on both {index[addr]} and {employee_id}")
        index[addr] = employee_id
    return index


_BY_EMAIL = _build_email_index()


def _resolve_caller(event: dict) -> dict[str, Any]:
    """Map the authenticated principal onto an employee record."""
    authorizer = (event.get("requestContext") or {}).get("authorizer") or {}
    oid = (authorizer.get("oid") or "").strip()
    email = (authorizer.get("email") or "").strip()
    upn = (authorizer.get("upn") or "").strip()

    if not (oid or email or upn):
        # Only reachable if a route was wired without the authorizer attached.
        # There is no identity, so there is nothing to authorize.
        raise _forbidden(
            "No caller identity on this request. The API Gateway authorizer must "
            "be attached to this method and must forward its context."
        )

    for value in (email, upn):
        employee_id = _BY_EMAIL.get(value.lower()) if value else None
        if employee_id:
            return {
                "employee_id": employee_id,
                "record": EMPLOYEES[employee_id],
                "oid": oid,
                "tid": authorizer.get("tid", ""),
                "upn": upn,
                "email": email,
            }

    # Name exactly what arrived, so the fix is a copy-paste rather than an
    # investigation. This is also how you learn which optional claims your
    # tenant emits in the OBO-exchanged token.
    raise _forbidden(
        "Authenticated principal is not linked to an employee record. Add their "
        "address as `entra_email` on a record in EMPLOYEES.",
        claims_seen={
            "email": email or "(absent)",
            "upn": upn or "(absent)",
            "oid": oid or "(absent)",
        },
    )


# ---------------------------------------------------------------------------
# Authorization predicates
# ---------------------------------------------------------------------------


def _is_hr(caller: dict) -> bool:
    # `is True` rather than truthiness: a bad seed value should fail closed, not
    # grant HR because a non-empty string happens to be truthy.
    return caller["record"].get("is_hr") is True


def _require_read(caller: dict, employee_id: str) -> None:
    if employee_id == caller["employee_id"] or _is_hr(caller):
        return
    raise _forbidden(
        f"{caller['employee_id']} may not read {employee_id}. You may read your "
        f"own record; only HR may read anyone else's."
    )


def _require_hr(caller: dict, action: str) -> None:
    if not _is_hr(caller):
        raise _forbidden(
            f"Only HR may {action}. {caller['employee_id']} "
            f"({caller['record']['name']}) is not HR."
        )


def _target_employee_id(caller: dict, pp: dict) -> str:
    """Resolve the {employee_id} path parameter, honouring the 'me' alias."""
    raw = (pp or {}).get("employee_id")
    if not raw:
        raise _bad_request("Missing path parameter: employee_id")
    return caller["employee_id"] if raw == "me" else raw


# ---------------------------------------------------------------------------
# Operations. Uniform signature: (caller, path_params, query, body) -> (status, body)
# ---------------------------------------------------------------------------


def create_leave_request(caller: dict, pp: dict, qs: dict, body: dict) -> tuple[int, dict]:
    """Always for the CALLER. Any employee_id in the path is ignored.

    The clearest case of deriving the subject from identity: there is no
    argument for "who", so a prompt cannot express "request leave as somebody
    else".
    """
    employee_id = caller["employee_id"]

    for field in ("start_date", "end_date", "leave_type"):
        if not body.get(field):
            raise _bad_request(f"Missing required field: {field}")

    start = _parse_date(body["start_date"], "start_date")
    end = _parse_date(body["end_date"], "end_date")
    if end < start:
        raise _bad_request("end_date must be on or after start_date")

    leave_type = body["leave_type"]
    if leave_type not in ALLOWED_LEAVE_TYPES:
        raise _bad_request(f"leave_type must be one of {sorted(ALLOWED_LEAVE_TYPES)}")

    days = _business_days(start, end)
    if days == 0:
        raise _bad_request(
            "That range contains no working days, so there is nothing to book."
        )

    clash = next(
        (
            lr
            for lr in LEAVE_REQUESTS
            if lr["employee_id"] == employee_id
            and lr["status"] in OPEN_STATUSES
            and _overlaps(start, end, lr["start_date"], lr["end_date"])
        ),
        None,
    )
    if clash:
        raise _conflict(
            f"Overlaps existing {clash['status']} request {clash['request_id']} "
            f"({clash['start_date']} to {clash['end_date']})",
            conflicting_request_id=clash["request_id"],
        )

    deducts = leave_type not in NON_DEDUCTIBLE_LEAVE_TYPES
    balance = EMPLOYEES[employee_id]["leave_balance"]
    if deducts and days > balance:
        raise _bad_request(
            f"{days} working day(s) requested but the balance is {balance}."
        )

    request = {
        "request_id": _next_id("LR", LEAVE_REQUESTS, "request_id", 3),
        "employee_id": employee_id,
        "start_date": body["start_date"],
        "end_date": body["end_date"],
        "leave_type": leave_type,
        "days": days,
        "note": body.get("note"),
        "status": "pending",
        "created_at": _now(),
        "decided_by": None,
        "decided_at": None,
        "decision_comment": None,
    }
    LEAVE_REQUESTS.append(request)

    # The balance moves at APPROVAL, not here. Surfacing the pending effect lets
    # the model say something useful instead of "submitted successfully".
    return 201, {
        **request,
        "employee_name": EMPLOYEES[employee_id]["name"],
        "deducts_from_balance": deducts,
        "balance_if_approved": balance - days if deducts else balance,
    }


def get_leave_balance(caller: dict, pp: dict, qs: dict, body: dict) -> tuple[int, dict]:
    employee_id = _target_employee_id(caller, pp)
    _employee(employee_id)
    _require_read(caller, employee_id)

    e = EMPLOYEES[employee_id]
    pending_days = sum(
        lr["days"]
        for lr in LEAVE_REQUESTS
        if lr["employee_id"] == employee_id and lr["status"] == "pending"
    )
    return 200, {
        "employee_id": employee_id,
        "name": e["name"],
        "department": e["department"],
        "leave_balance": e["leave_balance"],
        "pending_days": pending_days,
        # The number people actually want: what is left if everything pending
        # gets approved.
        "available_after_pending": e["leave_balance"] - pending_days,
    }


def update_employee(caller: dict, pp: dict, qs: dict, body: dict) -> tuple[int, dict]:
    """HR-only field edit."""
    _require_hr(caller, "update employee records")
    employee_id = _target_employee_id(caller, pp)
    _employee(employee_id)

    field = body.get("field")
    value = body.get("value")
    if field is None or value is None:
        raise _bad_request("Both 'field' and 'value' are required")
    if field not in ALLOWED_UPDATE_FIELDS:
        raise _bad_request(
            f"Cannot update field '{field}'. "
            f"Only {sorted(ALLOWED_UPDATE_FIELDS)} are allowed."
        )

    old_value = EMPLOYEES[employee_id].get(field)
    EMPLOYEES[employee_id][field] = value
    return 200, {
        "employee_id": employee_id,
        "field": field,
        "old_value": old_value,
        "new_value": value,
        "updated_by": caller["employee_id"],
        "updated_at": _now(),
    }


def get_employee_info(caller: dict, pp: dict, qs: dict, body: dict) -> tuple[int, dict]:
    employee_id = _target_employee_id(caller, pp)
    _employee(employee_id)
    _require_read(caller, employee_id)

    info = _public(employee_id)
    info["leave_request_count"] = sum(
        1 for lr in LEAVE_REQUESTS if lr["employee_id"] == employee_id
    )
    info["pending_leave_request_count"] = sum(
        1
        for lr in LEAVE_REQUESTS
        if lr["employee_id"] == employee_id and lr["status"] == "pending"
    )
    # Lets the model orient itself, and makes the identity hop visible.
    info["is_self"] = employee_id == caller["employee_id"]
    info["viewed_by"] = caller["employee_id"]
    return 200, info


def whoami(caller: dict, pp: dict, qs: dict, body: dict) -> tuple[int, dict]:
    """Who the API thinks you are, and what that lets you do.

    Makes the identity hop observable end to end: if the OBO chain delivered the
    wrong user, this is where it shows. It also hands the model the caller's
    employee_id, so it stops asking the user for one.
    """
    hr = _is_hr(caller)
    return 200, {
        **_public(caller["employee_id"]),
        "signed_in_as": caller["email"] or caller["upn"],
        "can": {
            "view_own_record": True,
            "request_leave": True,
            "cancel_own_leave": True,
            "view_all_employees": hr,
            "approve_or_reject_leave": hr,
            "edit_employee_records": hr,
            "adjust_leave_balances": hr,
        },
    }


def list_employees(caller: dict, pp: dict, qs: dict, body: dict) -> tuple[int, dict]:
    """HR-only staff list, optionally filtered by department."""
    _require_hr(caller, "list employees")
    rows = [_public(eid) for eid in sorted(EMPLOYEES)]
    department = (qs or {}).get("department")
    if department:
        rows = [r for r in rows if r["department"].lower() == department.lower()]
    return 200, {"count": len(rows), "employees": rows}


def list_leave_requests(caller: dict, pp: dict, qs: dict, body: dict) -> tuple[int, dict]:
    """Your own requests, or — for HR — everyone's. HR's approval queue is
    `?status=pending`.

    Each row says whether THIS caller may decide or cancel it, so the model can
    offer the right next action instead of guessing and collecting a 403.
    """
    qs = qs or {}
    me = caller["employee_id"]
    hr = _is_hr(caller)

    status = qs.get("status")
    if status and status != "all" and status not in LEAVE_STATUSES:
        raise _bad_request(f"status must be one of {sorted(LEAVE_STATUSES | {'all'})}")

    wanted = qs.get("employee_id")
    if wanted == "me":
        wanted = me
    if wanted and not hr and wanted != me:
        raise _forbidden(
            f"{me} may not list leave requests for {wanted}. You may list your "
            f"own; only HR may list anyone else's."
        )
    if not hr:
        wanted = me

    rows = []
    for lr in LEAVE_REQUESTS:
        if wanted and lr["employee_id"] != wanted:
            continue
        if status and status != "all" and lr["status"] != status:
            continue
        own = lr["employee_id"] == me
        rows.append({
            **lr,
            "employee_name": EMPLOYEES[lr["employee_id"]]["name"],
            "can_decide": hr and not own and lr["status"] == "pending",
            "can_cancel": (own or hr) and lr["status"] in OPEN_STATUSES,
        })
    rows.sort(key=lambda r: (r["start_date"], r["request_id"]))
    return 200, {
        "scope": "all employees (HR)" if hr and not qs.get("employee_id") else (wanted or me),
        "count": len(rows),
        "leave_requests": rows,
    }


def update_leave_request(caller: dict, pp: dict, qs: dict, body: dict) -> tuple[int, dict]:
    """Move a request through its lifecycle.

        pending  --approved-->  approved   (HR, never your own; deducts balance)
        pending  --rejected-->  rejected   (HR, never your own)
        pending  --cancelled--> cancelled  (the requester, or HR)
        approved --cancelled--> cancelled  (the requester, or HR; refunds balance)

    Rejected and cancelled are final.
    """
    request = _find_request((pp or {}).get("request_id", ""))
    new_status = body.get("status")
    if new_status not in {"approved", "rejected", "cancelled"}:
        raise _bad_request("status must be one of ['approved', 'cancelled', 'rejected']")

    me = caller["employee_id"]
    owner = request["employee_id"]
    deducts = request["leave_type"] not in NON_DEDUCTIBLE_LEAVE_TYPES
    balance_change = 0

    if new_status in {"approved", "rejected"}:
        _require_hr(caller, "approve or reject leave")
        if owner == me:
            # Separation of duties. HR's own leave goes to the other HR person.
            raise _forbidden(
                "You may not decide your own leave request. Another HR person must."
            )
        if request["status"] != "pending":
            raise _conflict(
                f"Request {request['request_id']} is already {request['status']}. "
                f"Only pending requests can be approved or rejected."
            )
        if new_status == "approved" and deducts:
            balance = EMPLOYEES[owner]["leave_balance"]
            # Re-checked now, not trusted from request time: the balance may
            # have moved since (another approval, an HR adjustment).
            if request["days"] > balance:
                raise _conflict(
                    f"Cannot approve: {request['days']} day(s) needed but "
                    f"{owner} now has {balance}."
                )
            balance_change = -request["days"]
    else:
        if owner != me and not _is_hr(caller):
            raise _forbidden("You may only cancel your own leave requests.")
        if request["status"] not in OPEN_STATUSES:
            raise _conflict(
                f"Request {request['request_id']} is {request['status']} and "
                f"cannot be cancelled."
            )
        if request["status"] == "approved" and deducts:
            balance_change = request["days"]

    EMPLOYEES[owner]["leave_balance"] += balance_change
    request["status"] = new_status
    request["decided_by"] = me
    request["decided_at"] = _now()
    request["decision_comment"] = body.get("comment")

    return 200, {
        **request,
        "employee_name": EMPLOYEES[owner]["name"],
        "balance_change": balance_change,
        "balance_after": EMPLOYEES[owner]["leave_balance"],
    }


def adjust_leave_balance(caller: dict, pp: dict, qs: dict, body: dict) -> tuple[int, dict]:
    """HR-only balance change: annual grant, carry-over, correction."""
    _require_hr(caller, "adjust leave balances")
    employee_id = _target_employee_id(caller, pp)
    _employee(employee_id)
    if employee_id == caller["employee_id"]:
        # Same separation-of-duties rule as approvals.
        raise _forbidden("You may not adjust your own leave balance.")

    delta = body.get("delta")
    # bool is a subclass of int, so `True` would otherwise pass as +1.
    if not isinstance(delta, int) or isinstance(delta, bool) or delta == 0:
        raise _bad_request("delta must be a non-zero whole number of days, e.g. 5 or -2")
    reason = body.get("reason")
    if not isinstance(reason, str) or not reason.strip():
        raise _bad_request("reason is required")

    old = EMPLOYEES[employee_id]["leave_balance"]
    new = old + delta
    if new < 0:
        raise _bad_request(f"Adjustment would leave a negative balance ({old} {delta:+d}).")
    EMPLOYEES[employee_id]["leave_balance"] = new

    record = {
        "adjustment_id": _next_id("ADJ", BALANCE_ADJUSTMENTS, "adjustment_id", 3),
        "employee_id": employee_id,
        "employee_name": EMPLOYEES[employee_id]["name"],
        "delta": delta,
        "reason": reason.strip(),
        "old_balance": old,
        "new_balance": new,
        "adjusted_by": caller["employee_id"],
        "adjusted_at": _now(),
    }
    BALANCE_ADJUSTMENTS.append(record)
    return 200, record


# ---------------------------------------------------------------------------
# Route table: (HTTP method, API Gateway resource template) -> handler
# ---------------------------------------------------------------------------

Handler = Callable[[dict, dict, dict, dict], "tuple[int, dict]"]

ROUTES: dict[tuple[str, str], Handler] = {
    ("GET",   "/me"):                                        whoami,
    ("GET",   "/employees"):                                 list_employees,
    ("GET",   "/employees/{employee_id}"):                   get_employee_info,
    ("PATCH", "/employees/{employee_id}"):                   update_employee,
    ("GET",   "/employees/{employee_id}/leave-balance"):     get_leave_balance,
    ("POST",  "/employees/{employee_id}/leave-adjustments"): adjust_leave_balance,
    ("POST",  "/employees/{employee_id}/leave-requests"):    create_leave_request,
    ("GET",   "/leave-requests"):                            list_leave_requests,
    ("PATCH", "/leave-requests/{request_id}"):               update_leave_request,
}


# ---------------------------------------------------------------------------
# API Gateway entry point
# ---------------------------------------------------------------------------


def _response(status: int, body: dict) -> dict:
    return {
        "statusCode": status,
        "headers": {"Content-Type": "application/json"},
        "body": json.dumps(body),
    }


def lambda_handler(event: dict, context: Any) -> dict:
    method = event.get("httpMethod", "")
    resource = event.get("resource", "")
    path_params = event.get("pathParameters") or {}
    query = event.get("queryStringParameters") or {}
    raw_body = event.get("body")

    if raw_body:
        try:
            body = json.loads(raw_body)
        except json.JSONDecodeError:
            return _response(400, {"detail": "Request body is not valid JSON"})
        if not isinstance(body, dict):
            return _response(400, {"detail": "Request body must be a JSON object"})
    else:
        body = {}

    handler = ROUTES.get((method, resource))
    if handler is None:
        return _response(404, {"detail": f"No route for {method} {resource}"})

    try:
        # Identity first: no handler runs before we know who is calling.
        caller = _resolve_caller(event)
        print(
            f"{method} {resource} caller={caller['employee_id']} "
            f"({caller['record']['name']}) is_hr={caller['record']['is_hr']}"
        )
        status, payload = handler(caller, path_params, query, body)
    except ApiError as e:
        # Log denials with the actor so a refusal is explainable afterwards —
        # what you want when a model reports "access denied" to a user.
        print(f"{e.status} {method} {resource}: {e.detail}")
        return _response(e.status, {"detail": e.detail, **e.extra})

    return _response(status, payload)
