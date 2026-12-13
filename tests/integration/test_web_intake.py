"""Day-1 web layer: browser intake -> case-state note in the vault.

Asserts the gate: POST /case/new creates a case, classifies its evidence sources,
writes ``Evidence/case-state.md`` to the (local-fallback) vault, and exposes status.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from linuxir.casestore import CaseIntake, CaseStore, IntakeRejected, detect_source_type
from linuxir.web.server import _dotenv_value, create_app

EVIDENCE = Path(__file__).resolve().parents[1] / "fixtures" / "evidence"


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("CASE_DIR", str(tmp_path))
    monkeypatch.setenv("EVIDENCE_ROOT", str(EVIDENCE))
    monkeypatch.delenv("OBSIDIAN_API_KEY", raising=False)  # force local fallback
    return TestClient(create_app())


def test_healthz(client):
    j = client.get("/healthz").json()
    assert j["ok"] is True
    assert j["obsidian_configured"] is False  # no key -> local fallback


def test_case_new_writes_vault_note(client):
    payload = {
        "client_name": "Acme Corp",
        "industry": "Healthcare",
        "suspected_breach_date": "2022-03",
        "context": "SOC reported suspicious cron and outbound beaconing.",
        "evidence_paths": [str(EVIDENCE), str(EVIDENCE / "var/log/auth.log")],
    }
    r = client.post("/case/new", json=payload)
    assert r.status_code == 200, r.text
    j = r.json()

    assert j["case_id"].startswith("acme-corp-")
    assert j["phase"] == "intake"
    assert j["note"]["transport"] == "local"

    # source-type classification
    types = {s["path"]: s["type"] for s in j["sources"]}
    assert types[str(EVIDENCE)] == "mounted_image"
    assert types[str(EVIDENCE / "var/log/auth.log")] == "log_file"
    assert all(s["exists"] for s in j["sources"])

    # the note actually landed on disk and carries the case context
    note = Path(j["note"]["path"])
    assert note.exists() and note.name == "case-state.md"
    assert note.parent.name == "Evidence"
    body = note.read_text()
    assert "Acme Corp" in body and "read-only" in body.lower()


def test_status_and_404(client):
    j = client.post(
        "/case/new",
        json={"client_name": "Beta", "evidence_paths": [str(EVIDENCE)]},
    ).json()
    cid = j["case_id"]

    s = client.get(f"/case/{cid}/status")
    assert s.status_code == 200
    assert s.json()["case_id"] == cid

    assert cid in client.get("/cases").json()["cases"]
    assert client.get("/case/does-not-exist/status").status_code == 404


def test_intake_requires_evidence(client):
    r = client.post("/case/new", json={"client_name": "NoEvidence", "evidence_paths": []})
    assert r.status_code == 422  # pydantic min_length=1


def test_detect_source_type():
    assert detect_source_type(Path("/x/capture.pcap")) == "pcap"
    assert detect_source_type(Path("/x/mem.lime")) == "memory_capture"
    assert detect_source_type(Path("/x/auth.log")) == "log_file"


def test_case_new_rejects_workspace_outside_case_dir(client, tmp_path):
    outside = tmp_path.parent / "elsewhere"
    for workspace in [str(outside), "../escape", "/etc/linuxir"]:
        r = client.post(
            "/case/new",
            json={"client_name": "Acme", "evidence_paths": [str(EVIDENCE)], "workspace": workspace},
        )
        assert r.status_code == 400, (workspace, r.text)
    assert not outside.exists()


def test_case_new_relative_workspace_lands_in_case_dir(client, tmp_path):
    r = client.post(
        "/case/new",
        json={"client_name": "Acme", "evidence_paths": [str(EVIDENCE)], "workspace": "my-case"},
    )
    assert r.status_code == 200, r.text
    assert Path(r.json()["workspace"]) == (tmp_path / "my-case").resolve()


def test_case_new_rejects_evidence_outside_evidence_root(client):
    for path in ["/", "/etc", str(EVIDENCE / ".." / "..")]:
        r = client.post("/case/new", json={"client_name": "Acme", "evidence_paths": [path]})
        assert r.status_code == 400, (path, r.text)
        assert "EVIDENCE_ROOT" in r.json()["detail"]


def test_case_new_rejects_nul_byte_paths_as_client_error(client):
    for field in (
        {"evidence_paths": ["a\x00b"]},
        {"evidence_paths": [str(EVIDENCE)], "workspace": "a\x00b"},
    ):
        r = client.post("/case/new", json={"client_name": "Acme", **field})
        assert r.status_code == 400, (field, r.text)  # not a 500 from a bare ValueError


def test_case_new_rejects_reusing_a_workspace(client):
    first = {"client_name": "Acme", "evidence_paths": [str(EVIDENCE)], "workspace": "shared"}
    assert client.post("/case/new", json=first).status_code == 200
    r = client.post("/case/new", json=first)
    assert r.status_code == 400
    assert "already exists" in r.json()["detail"]


def test_case_new_server_misconfiguration_is_not_a_client_error(tmp_path, monkeypatch):
    monkeypatch.setenv("CASE_DIR", str(tmp_path))
    monkeypatch.setenv("EVIDENCE_ROOT", str(EVIDENCE))
    monkeypatch.setenv("MAX_ITERATIONS", "ten")
    monkeypatch.delenv("OBSIDIAN_API_KEY", raising=False)
    client = TestClient(create_app(), raise_server_exceptions=False)
    r = client.post("/case/new", json={"client_name": "Acme", "evidence_paths": [str(EVIDENCE)]})
    assert r.status_code == 500


def test_dotenv_values_drop_inline_comments_but_keep_quoted_text():
    assert _dotenv_value('./evidence           # web GUI only (":"-separated)') == "./evidence"
    assert _dotenv_value("   # only a comment") == ""
    assert _dotenv_value("") == ""
    assert _dotenv_value('"a # not a comment"') == "a # not a comment"
    assert _dotenv_value("abc#def") == "abc#def"
    assert _dotenv_value('"./out" # cases') == "./out"
    assert _dotenv_value("'./out'   # cases") == "./out"
    assert _dotenv_value('"a # b" # c') == "a # b"


def test_env_template_values_parse_cleanly():
    template = Path(__file__).resolve().parents[2] / ".env.template"
    for line in template.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        _, _, raw = line.partition("=")
        assert "#" not in _dotenv_value(raw), line


def test_concurrent_requests_for_one_workspace_get_one_winner(tmp_path):
    import threading

    store = CaseStore(case_dir=tmp_path / "cases", evidence_roots=[EVIDENCE])
    intake = CaseIntake(client_name="Acme", evidence_paths=[str(EVIDENCE)], workspace="shared")
    results: list[str] = []
    barrier = threading.Barrier(8)

    def worker():
        barrier.wait()
        try:
            store.create(intake)
            results.append("ok")
        except IntakeRejected:
            results.append("rejected")

    threads = [threading.Thread(target=worker) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert results.count("ok") == 1
    assert results.count("rejected") == 7


def test_symlinked_workspace_creates_nothing_outside(tmp_path):
    cases = tmp_path / "cases"
    cases.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (cases / "ws").symlink_to(outside, target_is_directory=True)
    store = CaseStore(case_dir=cases, evidence_roots=[EVIDENCE])
    # Bypass the pre-check to model a symlink swapped in after it ran.
    with pytest.raises(IntakeRejected):
        store._claim_workspace(cases / "ws")
    assert list(outside.iterdir()) == []


def test_rejected_evidence_leaves_no_workspace(tmp_path):
    cases = tmp_path / "cases"
    store = CaseStore(case_dir=cases, evidence_roots=[EVIDENCE])
    with pytest.raises(IntakeRejected):
        store.create(CaseIntake(client_name="Acme", evidence_paths=["/etc"], workspace="ws"))
    assert not (cases / "ws").exists()


def test_filesystem_root_as_evidence_root_allows_absolute_paths(tmp_path):
    store = CaseStore(case_dir=tmp_path, evidence_roots=[Path("/")])
    assert store._evidence_path(str(EVIDENCE)) == EVIDENCE.resolve()


def test_relative_evidence_prefers_the_root_where_it_exists(tmp_path):
    a, b = tmp_path / "a", tmp_path / "b"
    a.mkdir()
    (b / "host2").mkdir(parents=True)
    store = CaseStore(case_dir=tmp_path / "cases", evidence_roots=[a, b])
    assert store._evidence_path("host2") == (b / "host2").resolve()
    assert store._evidence_path("missing") == (a / "missing").resolve()


def test_failed_creation_releases_the_workspace_for_a_retry(tmp_path, monkeypatch):
    from linuxir import casestore

    cases = tmp_path / "cases"
    store = CaseStore(case_dir=cases, evidence_roots=[EVIDENCE])
    intake = CaseIntake(client_name="Acme", evidence_paths=[str(EVIDENCE)], workspace="a/b")

    def broken_write(self, *args, **kwargs):
        raise OSError("disk full")

    with monkeypatch.context() as m:
        m.setattr(casestore.ObsidianServer, "write", broken_write)
        with pytest.raises(OSError, match="disk full"):
            store.create(intake)
    assert not (cases / "a").exists()  # the claimed dir and the parent it made are gone
    assert store.list_ids() == []

    entry = store.create(intake)  # the retry is not rejected as "already exists"
    assert Path(entry.state.workspace) == (cases / "a" / "b").resolve()


def test_failed_creation_keeps_a_sibling_workspace(tmp_path):
    cases = tmp_path / "cases"
    store = CaseStore(case_dir=cases, evidence_roots=[EVIDENCE])
    store.create(CaseIntake(client_name="Acme", evidence_paths=[str(EVIDENCE)], workspace="a/x"))
    new_parents = store._claim_workspace((cases / "a" / "y").resolve())
    store._release_workspace((cases / "a" / "y").resolve(), new_parents)
    assert (cases / "a" / "x").is_dir()
    assert not (cases / "a" / "y").exists()


def test_workspace_cannot_nest_inside_or_around_another_case(tmp_path):
    cases = tmp_path / "cases"
    store = CaseStore(case_dir=cases, evidence_roots=[EVIDENCE])
    first = store.create(CaseIntake(client_name="Acme", evidence_paths=[str(EVIDENCE)]))
    name = Path(first.state.workspace).name
    for ws in (f"{name}/audit/x", f"{name}/sub"):
        with pytest.raises(IntakeRejected, match="overlaps"):
            store.create(CaseIntake(client_name="B", evidence_paths=[str(EVIDENCE)], workspace=ws))
    store.create(CaseIntake(client_name="C", evidence_paths=[str(EVIDENCE)], workspace="p/q"))
    with pytest.raises(IntakeRejected, match="already exists|overlaps"):
        store._workspace_for("d", "p")  # would contain case C's workspace
    assert sorted(p.name for p in Path(first.state.workspace).iterdir()) == [
        "Corrections",
        "audit",
        "vault",
    ]


def test_workspace_cannot_nest_inside_a_workspace_from_an_earlier_process(tmp_path):
    cases = tmp_path / "cases"
    old = CaseStore(case_dir=cases, evidence_roots=[EVIDENCE])
    entry = old.create(CaseIntake(client_name="Acme", evidence_paths=[str(EVIDENCE)]))
    fresh = CaseStore(case_dir=cases, evidence_roots=[EVIDENCE])  # registry is empty
    with pytest.raises(IntakeRejected, match="overlaps"):
        fresh._workspace_for("x", f"{Path(entry.state.workspace).name}/audit/x")


def test_workspace_under_a_regular_file_is_a_client_error(client, tmp_path):
    (tmp_path / "notes").write_text("not a directory")
    r = client.post(
        "/case/new",
        json={"client_name": "Acme", "evidence_paths": [str(EVIDENCE)], "workspace": "notes/x"},
    )
    assert r.status_code == 400, r.text


def test_rejections_do_not_reveal_server_paths(client, tmp_path):
    bad = [
        {"evidence_paths": ["/etc"]},
        {"evidence_paths": [str(EVIDENCE)], "workspace": "/elsewhere"},
        {"evidence_paths": [str(EVIDENCE)], "workspace": "dup"},
    ]
    assert client.post("/case/new", json={"client_name": "A", **bad[2]}).status_code == 200
    for fields in bad:
        r = client.post("/case/new", json={"client_name": "A", **fields})
        assert r.status_code == 400, (fields, r.text)
        detail = r.json()["detail"]
        assert str(tmp_path) not in detail and str(EVIDENCE) not in detail, detail


def test_symlinked_roots_accept_paths_spelled_with_the_link(tmp_path):
    (tmp_path / "real-ev" / "host1").mkdir(parents=True)
    (tmp_path / "real-cases").mkdir()
    (tmp_path / "outside").mkdir()
    (tmp_path / "ev").symlink_to(tmp_path / "real-ev", target_is_directory=True)
    (tmp_path / "cases").symlink_to(tmp_path / "real-cases", target_is_directory=True)
    # A link inside the root that points out of it is still rejected.
    (tmp_path / "real-ev" / "escape").symlink_to(tmp_path / "outside", target_is_directory=True)
    store = CaseStore(case_dir=tmp_path / "cases", evidence_roots=[tmp_path / "ev"])

    host1 = (tmp_path / "real-ev" / "host1").resolve()
    for spelled in ("host1", str(tmp_path / "ev" / "host1"), str(host1)):
        assert store._evidence_path(spelled) == host1, spelled
    for bad in (str(tmp_path / "ev" / "escape"), str(tmp_path / "ev" / ".." / "outside")):
        with pytest.raises(IntakeRejected):
            store._evidence_path(bad)

    entry = store.create(
        CaseIntake(
            client_name="Acme",
            evidence_paths=[str(tmp_path / "ev" / "host1")],
            workspace=str(tmp_path / "cases" / "acme"),
        )
    )
    assert Path(entry.state.workspace) == (tmp_path / "real-cases" / "acme").resolve()
    with pytest.raises(IntakeRejected):
        store._workspace_for("x", str(tmp_path / "cases" / ".." / "outside" / "x"))


def test_evidence_root_entries_are_stripped(tmp_path, monkeypatch):
    monkeypatch.setenv("EVIDENCE_ROOT", f"{tmp_path / 'a'}{os.pathsep} {tmp_path / 'b'} ")
    store = CaseStore(case_dir=tmp_path / "cases")
    assert store.evidence_roots == [(tmp_path / "a").resolve(), (tmp_path / "b").resolve()]
