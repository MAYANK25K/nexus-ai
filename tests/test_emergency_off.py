"""APR-13: the emergency approval path is switched off (decision D-04, MVP scope).

It needs three different eligible people and is not built. "Off" means there is no way to ask for it: no route, no
field on a decision and no method that skips the normal approval. When it is built (after the MVP), these tests are
replaced by the real APR-13 test.
"""
import os

import pytest
from pydantic import ValidationError

from nexus_api.approvals.service import ApprovalService
from nexus_api.web.app import DecisionIn, create_app
from nexus_api.web.security import WebSettings


@pytest.fixture
def paths(monkeypatch):
    for name in ("NEXUS_APP_PASSWORD", "NEXUS_AUTH_PASSWORD"):  # read by create_app; nothing connects
        monkeypatch.setenv(name, os.environ.get(name, "not-used"))
    app = create_app(settings=WebSettings(origin="http://127.0.0.1:8000", csrf_key=b"k" * 32), svc=object(),
                     limiter=object())
    return [getattr(route, "path", "") for route in app.routes]


def test_apr13_no_route_offers_an_emergency_path(paths):
    assert any("approv" in p for p in paths), "control: the approval routes are listed"
    assert not [p for p in paths if "emergency" in p.lower() or "break-glass" in p.lower()]


@pytest.mark.parametrize("extra", ["emergency", "break_glass", "skip_approval"])
def test_apr13_a_decision_cannot_carry_an_emergency_flag(extra):
    DecisionIn(approve=True, action_hash="x")
    with pytest.raises(ValidationError):
        DecisionIn(approve=True, action_hash="x", **{extra: True})


def test_apr13_the_approval_service_has_no_shortcut():
    names = [n for n in dir(ApprovalService) if not n.startswith("__")]
    assert not [n for n in names if "emergency" in n or "break_glass" in n or "bypass" in n]
