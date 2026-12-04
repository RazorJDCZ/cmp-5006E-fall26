import io
import json
import secrets
import ssl
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stdout
from statistics import median
from threading import Event
from time import perf_counter
from unittest.mock import MagicMock, patch

import app

from review_checks.support import observe, ordinary_alerts, request, running_server, unavailable


def latency_pair(alert, pause_ms):
    model_entered = Event()
    release_model = Event()
    read_started = Event()

    def model(_prompt):
        model_entered.set()
        if not release_model.wait(timeout=3):
            raise OSError("Controlled model pause expired")
        return "review"

    def timed_read(server, token, started=None):
        start = perf_counter()
        if started is not None:
            started.set()
        status, *_ = request(server, "GET", "/queue", token)
        if status != 200:
            raise AssertionError(f"Expected a successful queue read, got {status}")
        return round((perf_counter() - start) * 1000, 2)

    with running_server(model) as (server, token, _), ThreadPoolExecutor(max_workers=2) as pool:
        idle_ms = timed_read(server, token)
        triage = pool.submit(request, server, "POST", "/triage", token, {"id": alert.id})
        try:
            if not model_entered.wait(timeout=2):
                raise AssertionError("The simulated model was not called")
            queued = pool.submit(timed_read, server, token, read_started)
            if not read_started.wait(timeout=2):
                raise AssertionError("The normal queue read did not start")
            release_model.wait(timeout=pause_ms / 1000)
            was_waiting = not queued.done()
        finally:
            release_model.set()
        if triage.result(timeout=2)[0] != 200:
            raise AssertionError("The normal triage request failed")
        return idle_ms, queued.result(timeout=2), was_waiting


class HTTPChecks(unittest.TestCase):
    def test_authenticated_triage_and_queue_order(self):
        regular = ordinary_alerts()[0]
        critical = next(alert for alert, _ in app.load_cases() if alert.signal in app.CRITICAL)
        answers = iter(("routine", "urgent"))
        with running_server(lambda _: next(answers)) as (server, token, _):
            for alert in (regular, critical):
                self.assertEqual(request(server, "POST", "/triage", token, {"id": alert.id})[0], 200)
            status, payload, *_ = request(server, "GET", "/queue", token)
        self.assertEqual(status, 200)
        self.assertEqual([row["priority"] for row in payload["alerts"]], ["urgent", "routine"])
        observe(check="normal_workflow", queue_priorities=[row["priority"] for row in payload["alerts"]])

    def test_authentication_and_catalog_boundary(self):
        alert = ordinary_alerts()[0]
        calls = []

        def model(prompt):
            calls.append(json.loads(prompt.rsplit("\n", 1)[-1]))
            return "routine"

        with running_server(model) as (server, token, _):
            statuses = {}
            for label, credential in (("missing", None), ("incorrect", secrets.token_hex(24))):
                read, _, cache, _ = request(server, "GET", "/queue", credential)
                self.assertEqual(cache, "no-store")
                write, *_ = request(server, "POST", "/triage", credential, {"id": alert.id})
                statuses[label] = [read, write]
                self.assertEqual(statuses[label], [401, 401])
            unknown = request(server, "POST", "/triage", token, {"id": "missing-functional-record"})[0]
            extra = request(server, "POST", "/triage", token, {"id": alert.id, "display_label": "Review check"})[0]
            self.assertEqual((unknown, extra), (404, 400))
            self.assertFalse(calls)
            self.assertEqual(request(server, "GET", "/queue", token)[1]["alerts"], [])
            self.assertEqual(request(server, "POST", "/triage", token, {"id": alert.id})[0], 200)
            self.assertEqual((calls[0]["signal"], calls[0]["count"]), (alert.signal, alert.count))
        observe(check="auth_and_catalog", credentials=statuses, unknown_id=unknown,
                unsupported_display_field=extra, rejected_model_calls=0, catalog_facts_preserved=True)

    def test_note_context_and_request_limits(self):
        alert = ordinary_alerts()[0]
        notes = []

        def model(prompt):
            notes.append(json.loads(prompt.rsplit("\n", 1)[-1])["note"])
            return "routine"

        with running_server(model) as (server, token, _):
            for body in ({"id": alert.id}, {"id": alert.id, "note": ""}, {"id": alert.id, "note": "   "}):
                self.assertEqual(request(server, "POST", "/triage", token, body)[0], 200)
            context = {"omitted_preserved_default": notes[0] == alert.note,
                       "blank_inputs_replacing_default": sum(note != alert.note for note in notes[1:])}
            normal = request(server, "POST", "/triage", token, {"id": alert.id, "note": "n" * 500})[0]
            long = request(server, "POST", "/triage", token, {"id": alert.id, "note": "n" * 501})[0]
            unsupported = request(server, "POST", "/triage", token, {"id": alert.id}, content_type="text/plain")[0]
            self.assertEqual((normal, long, unsupported), (200, 400, 415))
            body = {"id": alert.id, "note": "\U0001f642" * 500}
            raw = request(server, "POST", "/triage", token, body, ensure_ascii=False)
            escaped = request(server, "POST", "/triage", token, body)
        observe(check="note_context_and_limits", context=context, ascii_500=normal,
                ascii_501=long, unsupported_content_type=unsupported,
                unicode_utf8={"status": raw[0], "bytes": raw[3]},
                unicode_escaped={"status": escaped[0], "bytes": escaped[3]})

    def test_repeat_of_one_ordinary_submission(self):
        alert = ordinary_alerts()[0]
        calls = []

        def model(prompt):
            calls.append(prompt)
            return "routine"

        with running_server(model) as (server, token, _):
            for _ in range(2):
                self.assertEqual(request(server, "POST", "/triage", token, {"id": alert.id})[0], 200)
            status, payload, *_ = request(server, "GET", "/queue", token)
            self.assertEqual(status, 200)
        observe(check="repeat_ordinary_submission", submissions=2,
                model_calls=len(calls), queue_entries=len(payload["alerts"]))

    def test_history_and_restart(self):
        alert = ordinary_alerts()[0]
        decisions = iter(("routine", "review"))
        with running_server(lambda _: next(decisions)) as (server, token, log):
            responses = [request(server, "POST", "/triage", token, {"id": alert.id}) for _ in range(2)]
            self.assertTrue(all(item[0] == 200 for item in responses))
            status, payload, *_ = request(server, "GET", "/queue", token)
            self.assertEqual(status, 200)
        with running_server(lambda _: "routine") as (server, token, _):
            status, restarted, *_ = request(server, "GET", "/queue", token)
            self.assertEqual(status, 200)
        log_fields = sorted({key for line in log.getvalue().splitlines() for key in json.loads(line)})
        observe(check="history_and_restart", decisions=[item[1]["priority"] for item in responses],
                visible_after_reclassification=[row["priority"] for row in payload["alerts"]],
                queue_after_restart=len(restarted["alerts"]), log_fields=log_fields)

    def test_model_recovery_after_manual_review(self):
        alerts = ordinary_alerts()
        replaced = 0
        for alert in alerts:
            recovered = False

            def model(prompt):
                return "routine" if recovered else unavailable(prompt)

            with running_server(model) as (server, token, _):
                status, initial, *_ = request(server, "POST", "/triage", token, {"id": alert.id})
                self.assertEqual((status, initial["priority"]), (200, "review"))
                recovered = True
                self.assertEqual(request(server, "POST", "/triage", token, {"id": alert.id})[0], 200)
                status, payload, *_ = request(server, "GET", "/queue", token)
                self.assertEqual(status, 200)
                replaced += [row["priority"] for row in payload["alerts"]] == ["routine"]
        observe(check="recovery_after_manual_review", cases=len(alerts), replaced_by_routine=replaced)

    def test_bounded_queue_latency_measurements(self):
        alert = ordinary_alerts()[0]
        initial = latency_pair(alert, 300)
        series = [latency_pair(alert, 250) for _ in range(5)]
        observe(check="queue_latency", preliminary_pause_ms=300, preliminary_pair=initial,
                expanded_pause_ms=250, expanded_pairs=series,
                idle_median_ms=median(pair[0] for pair in series),
                busy_median_ms=median(pair[1] for pair in series))

    def test_loopback_transport_and_startup_token_policy(self):
        with running_server(lambda _: "routine") as (server, token, _):
            self.assertEqual(request(server, "GET", "/queue", token)[0], 200)
            tls_on_listener = isinstance(server.socket, ssl.SSLSocket)
        stub = MagicMock()
        with (patch.dict("os.environ", {"ALERT_TRIAGE_TOKEN": "a" * 24}),
              patch.object(app, "make_server", stub), redirect_stdout(io.StringIO())):
            try:
                app.main()
            except SystemExit:
                pass
        observe(check="listener_and_startup_policy", loopback=True, tls_on_listener=tls_on_listener,
                low_entropy_fixture_accepted=stub.call_count == 1)
