"""Programs that use the API rely on these HTTP statuses, so a change here has to be made on purpose."""
import pytest

from nexus_api.web.app import STATUS

GOLDEN = {
    "TOOL_RATE_LIMITED": 429, "TOOL_CIRCUIT_OPEN": 503, "TOOL_TIMEOUT": 504,
    "TOOL_FAILED": 502, "TOOL_OUTPUT_INVALID": 502,
    "BUDGET_ITERATIONS": 422, "BUDGET_TOOL_CALLS": 422, "BUDGET_TOKENS": 422,
    "MODEL_UNAVAILABLE": 503, "MODEL_OUTPUT_INVALID": 502, "ROUTE_NOT_ALLOWED": 502, "LEAK_BLOCKED": 503,
    "SESSION_INVALID": 401, "FORBIDDEN": 403, "MFA_REQUIRED": 403, "REAUTH_REQUIRED": 403, "NOT_FOUND": 404,
}


@pytest.mark.parametrize("code, status", sorted(GOLDEN.items()))
def test_error_code_maps_to_the_agreed_http_status(code, status):
    assert STATUS.get(code, 400) == status


def test_no_code_maps_to_a_success_or_server_bug_status():
    assert all(400 <= v < 600 and v != 500 for v in STATUS.values())
