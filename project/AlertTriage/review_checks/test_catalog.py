import json
import secrets
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import app

from review_checks.support import observe


class CatalogChecks(unittest.TestCase):
    def test_shipped_catalog_has_unique_ids(self):
        alerts = [alert for alert, _ in app.load_cases()]
        self.assertTrue(alerts)
        self.assertEqual(len({alert.id for alert in alerts}), len(alerts))
        observe(check="shipped_catalog", entries=len(alerts), unique_ids=len({alert.id for alert in alerts}))

    def test_temporary_catalog_configuration(self):
        rows = json.loads(app.CATALOG_PATH.read_text(encoding="utf-8"))
        ordinary_rows = [row for row in rows if not row["expected_review"]]
        first, second = ordinary_rows[:2]
        fixtures = {
            "duplicate_id": [first, {**second, "id": first["id"]}],
            "empty_catalog": [],
            "text_in_boolean_field": [{**first, "sensor_review": "false"}],
        }
        results = {}
        with tempfile.TemporaryDirectory(prefix="alert-triage-catalog-") as folder:
            path = Path(folder) / "alerts.json"
            with patch.object(app, "CATALOG_PATH", path):
                for name, fixture in fixtures.items():
                    path.write_text(json.dumps(fixture), encoding="utf-8")
                    try:
                        with app.make_server(secrets.token_hex(24), port=0, model=lambda _: "routine") as server:
                            result = {"startup_accepted": True, "input_rows": len(fixture),
                                      "registered_rows": len(server.catalog)}
                            if name == "text_in_boolean_field":
                                alert = next(iter(server.catalog.values()))
                                decision = app.triage(alert, alert.note, lambda _: "routine")
                                result["priority"] = decision["priority"]
                                result["mode"] = decision["mode"]
                    except (ValueError, RuntimeError) as exc:
                        result = {"startup_accepted": False, "error_type": type(exc).__name__}
                    results[name] = result
        observe(check="temporary_catalog_configurations", outcomes=results)
