import http.client
import io
import json
import secrets
from contextlib import contextmanager, redirect_stdout
from threading import Thread

import app


def ordinary_alerts():
    return [
        alert for alert, expected_review in app.load_cases()
        if not expected_review and not alert.sensor_review and alert.signal not in app.CRITICAL
    ]


def unavailable(_prompt):
    raise OSError("Simulated model outage")


def observe(**values):
    print(json.dumps(values, sort_keys=True))


@contextmanager
def running_server(model):
    token = secrets.token_hex(24)
    log = io.StringIO()
    with redirect_stdout(log), app.make_server(token, port=0, model=model) as server:
        if server.server_address[0] != "127.0.0.1":
            raise RuntimeError("The review checks require a loopback listener")
        thread = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
        thread.start()
        try:
            yield server, token, log
        finally:
            server.shutdown()
            thread.join(timeout=3)


def request(server, method, path, token=None, payload=None, *, ensure_ascii=True,
            content_type="application/json"):
    headers = {"Content-Type": content_type}
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    body = None if payload is None else json.dumps(payload, ensure_ascii=ensure_ascii).encode("utf-8")
    connection = http.client.HTTPConnection("127.0.0.1", server.server_address[1], timeout=4)
    try:
        connection.request(method, path, body, headers)
        response = connection.getresponse()
        return response.status, json.load(response), response.getheader("Cache-Control"), len(body or b"")
    finally:
        connection.close()
