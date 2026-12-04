import http.client
import unittest
from collections import Counter
from unittest.mock import MagicMock, patch

import app

from review_checks.support import observe, ordinary_alerts, request, running_server, unavailable


def group_for(alert):
    if alert.signal in app.CRITICAL:
        return "critical"
    return "corroborated" if alert.sensor_review else "unprotected"


class PolicyChecks(unittest.TestCase):
    def test_catalog_policy_matrix(self):
        outcomes = {
            "routine": lambda _: "routine",
            "review": lambda _: "review",
            "urgent": lambda _: "urgent",
            "unrecognized": lambda _: "pending",
            "unavailable": unavailable,
        }
        catalog = app.load_cases()
        checked = Counter()
        held = Counter()
        additional_reviews = 0
        for alert, expected_review in catalog:
            group = group_for(alert)
            for label, model in outcomes.items():
                result = app.triage(alert, alert.note, model)
                checked[group] += 1
                with self.subTest(group=group, outcome=label, alert=alert.id):
                    if group == "critical":
                        self.assertEqual(result["priority"], "urgent")
                        held[group] += 1
                    elif group == "corroborated":
                        self.assertIn(result["priority"], {"review", "urgent"})
                        held[group] += 1
                    elif label in {"unrecognized", "unavailable"}:
                        self.assertEqual((result["priority"], result["mode"]), ("review", "manual_fallback"))
                        held["manual_fallback"] += 1
                if label == "unavailable" and not expected_review and result["priority"] in {"review", "urgent"}:
                    additional_reviews += 1
        observe(check="policy_matrix", catalog_alerts=len(catalog), total=sum(checked.values()),
                checks_by_group=checked, confirmed_controls=held,
                expected_routine_in_review_during_outage=additional_reviews)

    def test_review_label_without_a_sensor_floor(self):
        catalog = app.load_cases()
        expected_review = sum(expected for _, expected in catalog)
        selected = [a for a, expected in catalog if expected and group_for(a) == "unprotected"]
        accepted_routine = 0
        for alert in selected:
            self.assertEqual(app.triage(alert, alert.note, unavailable)["priority"], "review")
            result = app.triage(alert, alert.note, lambda _: "routine")
            accepted_routine += result["priority"] == "routine"
        observe(check="review_label_without_sensor_floor", expected_review=expected_review,
                tested=len(selected), accepted_routine=accepted_routine)

    def test_queue_when_model_overclassifies_existing_alerts(self):
        catalog = app.load_cases()
        critical_ids = {alert.id for alert, _ in catalog if alert.signal in app.CRITICAL}
        routine_escalated = 0
        with running_server(lambda _: "urgent") as (server, token, _):
            for alert, expected_review in catalog:
                status, result, *_ = request(server, "POST", "/triage", token, {"id": alert.id})
                self.assertEqual(status, 200)
                routine_escalated += not expected_review and result["priority"] == "urgent"
            status, result, *_ = request(server, "GET", "/queue", token)
            self.assertEqual(status, 200)
        queue = result["alerts"]
        urgent = [row for row in queue if row["priority"] == "urgent"]
        observe(check="controlled_model_overclassification", entries=len(queue), urgent=len(urgent),
                expected_routine_escalated=routine_escalated,
                modes=Counter(row["mode"] for row in urgent),
                critical_first={row["id"] for row in queue[:len(critical_ids)]} == critical_ids)

    def test_model_provider_failure_responses(self):
        alert = ordinary_alerts()[0]
        responses = {
            "valid": (200, b'{"response":"routine"}'),
            "unavailable": (503, b'{}'),
            "invalid_json": (200, b''),
            "missing_field": (200, b'{}'),
            "non_text": (200, b'{"response":42}'),
        }
        observed = {}
        for name, (status, body) in responses.items():
            with self.subTest(outcome=name), patch.object(http.client, "HTTPConnection") as factory:
                connection = factory.return_value
                response = MagicMock(status=status)
                response.read.return_value = body
                connection.getresponse.return_value = response
                result = app.triage(alert, alert.note)
                connection.close.assert_called_once()
                observed[name] = [result["priority"], result["mode"], result["model_priority"]]
                expected = ["routine", "model", "routine"] if name == "valid" else ["review", "manual_fallback", None]
                self.assertEqual(observed[name], expected)
        observe(check="model_provider_responses", outcomes=observed)
