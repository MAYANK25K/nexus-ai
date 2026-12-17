"""The story of tools/two_companies.py, run against the test database: Globex tries to reach the data of Acme.

Needs a real PostgreSQL. Without one the test is skipped, unless REQUIRE_DB=1 is set as in CI.
"""
import sys
from pathlib import Path

from db.conn import connect_admin
from test_api_db import env  # noqa: F401  (a fixture)

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
import two_companies  # noqa: E402


def test_one_company_cannot_reach_the_data_of_another(env):  # noqa: F811
    results = two_companies.run()
    assert [text for text, ok in results if not ok] == []
    assert len(results) == 18, "a check disappeared from the story"
    with connect_admin() as c:  # the step that switches the lock off must not leave it off
        assert c.execute("SELECT relrowsecurity FROM pg_class WHERE oid = 'app.incidents'::regclass").fetchone()[0]
