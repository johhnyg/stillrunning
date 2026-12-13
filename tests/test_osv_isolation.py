"""BUILD-4 / PR #23: a test not marked `network` never reaches api.osv.dev.

conftest gives such tests an OSV client that answers "could not be reached"
without a DNS lookup or a socket. Before, conftest stubbed only urlopen, but
osv.py opens URLs through build_opener(), so tests reached the real OSV.dev in
CI (and a check left running could connect during a later test).
"""
import socket

from stillrunning import claude_hook as ch, osv


def _watch(monkeypatch):
    seen = []

    def record(name):
        def refuse(*a, **k):
            seen.append(name)
            raise OSError("network disabled in this test")
        return refuse
    monkeypatch.setattr(socket, "getaddrinfo", record("getaddrinfo"))
    monkeypatch.setattr(socket, "create_connection", record("create_connection"))
    monkeypatch.setattr(socket.socket, "connect", record("connect"))
    return seen


def test_the_osv_client_does_not_touch_the_network(monkeypatch):
    seen = _watch(monkeypatch)
    answer, why = osv._call("POST", "/v1/query", {"package": {"name": "requests", "ecosystem": "PyPI"}})
    assert answer is None and why == "offline"
    assert seen == []


def test_the_vulnerability_check_answers_could_not_run_without_the_network(monkeypatch):
    seen = _watch(monkeypatch)
    monkeypatch.delenv("STILLRUNNING_CVE_CHECK", raising=False)
    result = ch.cve_lookup({"eco": "pip", "name": "requests", "version": "2.31.0"})
    assert result["status"] == "failed"
    assert seen == []
