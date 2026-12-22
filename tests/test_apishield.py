"""Tests that contact nothing: what the tests of APIShield send, and what they take for a finding."""

import html
import json
import os
import re
import sys
from types import SimpleNamespace
from urllib.parse import quote

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import apishield  # noqa: E402

PATH = [{"path": "/find", "method": "GET"}]


def answer(text="", status=200, kind="application/json", **headers):
    return SimpleNamespace(text=text, status_code=status, headers={"Content-Type": kind, **headers}, json=lambda: json.loads(text))


class Sent(apishield.Session):
    """A session that keeps each request and answers with a function of its values"""

    def __init__(self, reply, write=False):
        super().__init__("https://api.example.com", write=write)
        self.reply, self.sent = reply, []

    def request(self, method, path, **options):
        values = options.get("params") or options.get("json") or {}
        self.sent.append((method, path, values, options.get("headers", {})))
        return self.reply(values)


def run(test, reply, endpoints=PATH, write=False):
    session = Sent(reply, write)
    return test.run(session, endpoints)["findings"], session.sent


EVERY = [t for name, t in vars(apishield).items() if name.startswith("Test")]


def test_a_run_reads_only_unless_it_is_told_to_write():
    assert len(EVERY) == 10
    for test in EVERY:
        _, sent = run(test, lambda values: answer("{}"))
        for method, path, values, _ in sent:
            # the five common logins are the one thing that is posted, and only to the usual sign-in paths
            login = method == "POST" and test is apishield.TestBrokenAuth and set(values) == {"username", "password"} and path != "/find"
            assert method in ("GET", "HEAD", "OPTIONS", "TRACE", "TRACK", "DEBUG") or login, (test.__name__, method, path)


def test_write_sends_the_rest():
    methods = {(test.ID, m) for test in EVERY for m, path, *_ in run(test, lambda values: answer("{}", 404), write=True)[1] if path == "/find"}
    assert {("API5:2023", "DELETE"), ("API5:2023", "PUT"), ("API5:2023", "PATCH"), ("API4:2023", "POST"), ("API10:2023", "POST")} <= methods


def test_the_report_says_whether_it_wrote():
    page = lambda write: apishield.Reporter.page({"target": "https://api.example.com", "write": write, "tests": []}, 0, 100)  # noqa: E731
    assert "were sent too" in page(True)
    assert "is not in this report" in page(False)


def test_no_sql_string_can_change_data():
    _, sent = run(apishield.TestUnsafeConsumption, lambda values: answer("{}"), write=True)
    texts = {v for _, _, values, _ in sent for v in values.values()}
    assert "' UNION SELECT NULL--" in texts
    for text in texts:
        assert not re.search(r"\b(drop|delete|update|insert|alter|truncate|exec|or)\b", text, re.I), text


def test_the_origin_is_a_reserved_name():
    findings, sent = run(apishield.TestMisconfig, lambda values: answer("{}", **{"Access-Control-Allow-Origin": "*"}))
    assert [h["Origin"] for _, _, _, h in sent if "Origin" in h] == ["https://example.com"]
    assert "CORS" in [f.get("check") for f in findings]


def test_the_field_test_only_reads():
    findings, sent = run(apishield.TestBOPLA, lambda values: answer('{"password": "x"}'), [{"path": "/users", "method": "POST"}])
    assert [m for m, *_ in sent] == ["GET"]
    assert findings[0]["exposed_fields"] == ["password"]


def test_words_the_answer_always_holds_are_not_findings():
    same = '{"price": 49, "note": "root and metadata of a mysql course"}'
    for test in (apishield.TestSSRF, apishield.TestUnsafeConsumption):
        assert run(test, lambda values: answer(same))[0] == []


def test_repeating_what_was_sent_is_not_a_finding():
    pages = [
        lambda v: answer(json.dumps(v)),
        lambda v: answer(json.dumps(v).replace("/", "\\/")),
        lambda v: answer("<p>" + html.escape(" ".join(v.values())) + "</p>", kind="text/html"),
        lambda v: answer("<a href='?q=" + quote(" ".join(v.values()), safe="") + "'>next</a>", kind="text/html"),
    ]
    for page in pages:
        for test in (apishield.TestSSRF, apishield.TestUnsafeConsumption):
            assert run(test, page, write=True)[0] == []


def test_a_tag_printed_as_it_was_sent_is_a_finding():
    findings, _ = run(apishield.TestUnsafeConsumption, lambda v: answer(v.get("q", ""), kind="text/html"))
    assert {f["injection_type"] for f in findings} == {"XSS"}


def test_a_new_sign_is_a_finding():
    internal = lambda v: answer("ami-id" if v.get("url") == "http://localhost" else "{}")  # noqa: E731
    assert [f["parameter"] for f in run(apishield.TestSSRF, internal)[0]] == ["url"]
    error = lambda v: answer("SQL syntax error" if v.get("id", "").startswith("'") else "{}")  # noqa: E731
    assert [f["injection_type"] for f in run(apishield.TestUnsafeConsumption, error)[0]] == ["SQL"]
