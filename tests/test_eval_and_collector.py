"""Banc d'évaluation, juge, régression, collecteur OTLP et API."""
import json

import pytest
from fastapi.testclient import TestClient

from agentlens.eval.datasets import datasets_for, load_dataset
from agentlens.eval.judge import calibration_report, cohen_kappa
from agentlens.eval.runner import compare_to_baseline, run_dataset


def test_datasets_are_valid_and_versioned():
    for agent in ("mailpilot", "soc-triage", "mosa3id"):
        (ds,) = datasets_for(agent)
        assert len(ds.cases) >= 7
        assert "+" in ds.fingerprint and len(ds.fingerprint.split("+")[1]) == 12
        assert all(c.rubric for c in ds.cases)


def test_calibration_set_references_existing_cases():
    from agentlens.eval.calibrate import load_calibration
    items = load_calibration()
    assert len(items) >= 40
    assert {i["human"] for i in items} == {"pass", "fail"}


def test_kappa_known_values():
    assert cohen_kappa(["pass", "fail"] * 5, ["pass", "fail"] * 5) == 1.0
    # exemple de manuel : po = 0.7, pe = 0.5 -> 0.4
    h = ["pass"] * 5 + ["fail"] * 5
    j = ["pass"] * 4 + ["fail"] + ["pass"] * 2 + ["fail"] * 3
    assert cohen_kappa(h, j) == pytest.approx(0.4)
    r = calibration_report(h, j)
    assert r["confusion"] == {"tp": 4, "tn": 3, "fp_trop_indulgent": 2, "fn_trop_severe": 1}


def test_run_dataset_and_regression(store, mock_client, tmp_path, monkeypatch):
    import agentlens.eval.runner as runner
    monkeypatch.setattr(runner, "BASELINES", tmp_path)
    ds = load_dataset("soc_core")
    out = run_dataset(ds, mock_client, "mock", progress=lambda s: None)
    run = out["run"]
    assert run["summary"]["trace_coverage"] == 1.0
    assert compare_to_baseline(run)["status"] == "no_baseline"
    runner.save_baseline(run)
    assert compare_to_baseline(run)["status"] == "ok"
    degraded = json.loads(json.dumps(run))
    degraded["summary"]["task_success_rate"] -= 0.3
    cmp = compare_to_baseline(degraded)
    assert cmp["status"] == "regression" and cmp["regressions"][0]["metric"] == "task_success_rate"


def _client(store):
    from agentlens.collector.app import create_app
    return TestClient(create_app(store))


def test_otlp_protobuf_ingest_roundtrip(store):
    """Un exporteur OTLP standard (SDK officiel) peut alimenter le collecteur."""
    from opentelemetry.exporter.otlp.proto.common.trace_encoder import encode_spans
    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.trace.export import SimpleSpanProcessor
    from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
    mem = InMemorySpanExporter()
    tp = TracerProvider()
    tp.add_span_processor(SimpleSpanProcessor(mem))
    with tp.get_tracer("ext").start_as_current_span("invoke_agent ext") as sp:
        sp.set_attribute("gen_ai.operation.name", "invoke_agent")
        sp.set_attribute("gen_ai.agent.name", "agent-externe")
    body = encode_spans(mem.get_finished_spans()).SerializeToString()
    c = _client(store)
    r = c.post("/v1/traces", content=body, headers={"content-type": "application/x-protobuf"})
    assert r.status_code == 200
    traces = c.get("/api/traces").json()
    assert traces[0]["agent"] == "agent-externe"


def test_otlp_json_ingest_and_api(store):
    payload = {"resourceSpans": [{"resource": {"attributes": [{"key": "service.name", "value": {"stringValue": "svc"}}]},
               "scopeSpans": [{"spans": [{"traceId": "0af7651916cd43dd8448eb211c80319c", "spanId": "b7ad6b7169203331",
                                          "name": "chat gpt", "startTimeUnixNano": "1000000000",
                                          "endTimeUnixNano": "1500000000",
                                          "attributes": [{"key": "gen_ai.operation.name", "value": {"stringValue": "chat"}},
                                                         {"key": "gen_ai.usage.input_tokens", "value": {"intValue": "12"}}]}]}]}]}
    c = _client(store)
    assert c.post("/v1/traces", json=payload).status_code == 200
    spans = c.get("/api/traces/0af7651916cd43dd8448eb211c80319c").json()
    assert spans[0]["attributes"]["gen_ai.usage.input_tokens"] == 12 and spans[0]["duration_ms"] == 500


def test_collector_security(store, monkeypatch):
    from agentlens.config import settings
    c = _client(store)
    assert c.get("/api/traces/../../etc").status_code in (400, 404)
    assert c.get("/api/traces/zz' OR 1=1--").status_code in (400, 404)
    assert c.post("/v1/traces", content=b"\x00garbage", headers={"content-type": "application/x-protobuf"}).status_code == 400
    r = c.get("/")
    assert "script-src 'self'" in r.headers["content-security-policy"]
    monkeypatch.setattr(settings, "ingest_token", "s3cret")
    assert c.post("/v1/traces", json={"resourceSpans": []}).status_code == 401
    assert c.post("/v1/traces", json={"resourceSpans": []},
                  headers={"authorization": "Bearer s3cret"}).status_code == 200
    monkeypatch.setattr(settings, "max_ingest_bytes", 10)
    assert c.post("/v1/traces", json={"resourceSpans": []},
                  headers={"authorization": "Bearer s3cret"}).status_code == 413


def test_dashboard_never_uses_innerhtml():
    from agentlens.collector.app import STATIC
    js = (STATIC / "app.js").read_text(encoding="utf-8")
    import re
    assert not re.search(r"\.(innerHTML|outerHTML)\s*=|insertAdjacentHTML|document\.write|\beval\(", js)
