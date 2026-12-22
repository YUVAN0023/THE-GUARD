from datetime import datetime, timezone

import numpy as np
import pytest
from fastapi.testclient import TestClient

from backend.main import app
from fraud_detection.rules import Transaction, assess_transaction
from ml.risk_engine.fusion import (
    benign_reference_percentile, tail_evidence, fusion_score,
    threshold_for_fpr, binary_metrics, risk_index,
)


def transaction(**overrides):
    data = dict(amount_inr=500, payer_id="payer", payee_id="payee",
                timestamp=datetime.now(timezone.utc))
    data.update(overrides)
    return Transaction(**data)


def test_fraud_baseline_is_explainable():
    safe = assess_transaction(transaction())
    high = assess_transaction(transaction(amount_inr=150000, transactions_last_10m=12,
                                          is_new_device=True, is_new_payee=True))
    assert safe.decision == "MONITOR" and safe.risk_score == 0
    assert high.decision == "REVIEW" and high.severity == "CRITICAL"
    assert "HIGH_VELOCITY" in high.reasons
    assert 0 <= high.risk_score <= 100


def test_invalid_transaction_rejected():
    with pytest.raises(ValueError):
        assess_transaction(transaction(amount_inr=-1))
    with pytest.raises(ValueError):
        assess_transaction(transaction(payee_id="payer"))


def test_conservative_threshold_with_ties_and_zero_fpr():
    benign = np.array([0., 0.1, 0.2, 0.3, 0.3, 0.3, 0.4, 0.5, 0.6, 0.7])
    for target in (0.0, 0.1, 0.2, 0.5):
        threshold = threshold_for_fpr(benign, target)
        assert int((benign > threshold).sum()) <= int(np.floor(len(benign) * target))


def test_normalization_and_fusion():
    percentile = benign_reference_percentile([0.2, 0.3], [0.1, 0.2, 0.3])
    np.testing.assert_allclose(percentile, [2/3, 1])
    np.testing.assert_allclose(tail_evidence(percentile), [0, 1])
    scores = fusion_score([0.8, 0.2], [0.2, 0.8], [0.4, 0.4])
    np.testing.assert_allclose(scores, [0.75, 0.24])
    with pytest.raises(ValueError):
        fusion_score([0.1], [0.2, 0.3], [0.4])


def test_binary_metrics_and_risk_mapping():
    metrics = binary_metrics([0, 0, 1, 1], [0, 1, 1, 0])
    assert metrics.false_positive == metrics.false_negative == 1
    assert metrics.recall == metrics.false_positive_rate == 0.5
    scores = risk_index([0, 0.2, 0.5, 0.8, 1], 0.2, 0.8)
    assert scores[0] == 0 and scores[-1] == 100
    assert np.isclose(scores[1], 24) and np.isclose(scores[3], 74)


def test_api_health_and_readiness():
    client = TestClient(app)
    assert client.get("/health").json()["status"] == "ok"
    assert client.get("/readiness").json()["production_ready"] is False


def test_api_fraud_assessment_validation():
    client = TestClient(app)
    data = dict(amount_inr=100000, payer_id="A", payee_id="B",
                timestamp="2026-12-12T12:00:00+05:30", transactions_last_10m=12)
    response = client.post("/api/v1/fraud/assess", json=data)
    assert response.status_code == 200
    assert "HIGH_VELOCITY" in response.json()["reasons"]
    data["timestamp"] = "2026-12-12T12:00:00"
    assert client.post("/api/v1/fraud/assess", json=data).status_code == 422


def test_knowledge_retrieval_sources():
    from rag.retrieval import retrieve
    hits = retrieve("RBI digital payment controls", top_k=3)
    assert hits and hits[0].source_url.startswith("https://")
    assert any("rbi" in hit.publisher.lower() for hit in hits)
    assert retrieve("unfindablexxyz") == []
    with pytest.raises(ValueError):
        retrieve(" ")


def test_incident_draft_requires_human_review():
    from compliance.reporting import Incident, draft_incident_report
    report = draft_incident_report(Incident(
        title="Suspicious login surge", observed_at=datetime.now(timezone.utc),
        summary="Investigating repeated authentication attempts.",
        evidence=("Firewall alert A", "Event B")))
    assert report["status"] == "DRAFT_REQUIRES_HUMAN_REVIEW"
    assert report["reportability_assessment"] == "NOT_DETERMINED"
    with pytest.raises(ValueError):
        draft_incident_report(Incident("Bad", datetime(2026, 12, 12), "text", ()))


def test_intelligence_and_incident_api():
    client = TestClient(app)
    retrieval = client.post("/api/v1/intelligence/search", json={"query": "CERT-In cyber incident", "top_k": 3})
    assert retrieval.status_code == 200
    assert retrieval.json()["results"]
    assert client.post("/api/v1/intelligence/search", json={"query": ""}).status_code == 422
    report = client.post("/api/v1/incidents/draft", json={
        "title": "Network alert", "observed_at": "2026-12-12T18:00:00+05:30",
        "summary": "Unusual ingress", "evidence": ["Example event"]})
    assert report.status_code == 200
    assert report.json()["reportability_assessment"] == "NOT_DETERMINED"


def test_dashboard_shell():
    client = TestClient(app)
    response = client.get("/")
    assert response.status_code == 200
    assert "THE GUARD" in response.text
    assert client.get("/styles.css").status_code == 200
    assert client.get("/app.js").status_code == 200


def test_offline_network_bridge_feature_order_and_signed_log():
    torch = pytest.importorskip("torch")
    pd = pytest.importorskip("pandas")
    from ml.network_inference import GuardNetworkEnsemble

    class MockClassifier:
        def predict_proba(self, x):
            return np.tile([0.9, 0.1], (len(x), 1))

    class MockIsolation:
        def score_samples(self, x):
            return np.repeat(-0.6, len(x))

    class MockScaler:
        def transform(self, x):
            return x

    class MockAE(torch.nn.Module):
        def forward(self, tensor):
            return tensor

    ensemble = GuardNetworkEnsemble(
        feature_names=['a', 'b'], label_names=['BENIGN', 'DDOS'],
        xgb_model=MockClassifier(), isolation_model=MockIsolation(),
        autoencoder=MockAE(), autoencoder_scaler=MockScaler(),
        isolation_threshold=0.5, autoencoder_threshold=0.2)
    df = pd.DataFrame({'a': [1000.0], 'b': [0.0]})
    results = ensemble.analyze(df)
    assert len(results) == 1
    assert results[0]['autoencoder_error'] == 0.0
    assert results[0]['isolation_flag']
    assert not results[0]['autoencoder_flag']
    with pytest.raises(ValueError):
        ensemble.analyze(df[['b', 'a']])
    with pytest.raises(ValueError):
        ensemble.analyze([[float('nan'), 1]])


def test_network_endpoint_unconfigured(monkeypatch):
    monkeypatch.delenv("GUARD_DEMO_API_KEY", raising=False)
    monkeypatch.delenv("GUARD_MODEL_ROOT", raising=False)
    client = TestClient(app)
    resp = client.post("/api/v1/network/analyze", json={"flows": [{"x": 0.0}]})
    assert resp.status_code == 503


def test_network_endpoint_rejects_bad_key(monkeypatch, tmp_path):
    monkeypatch.setenv("GUARD_DEMO_API_KEY", "long-development-only-secret")
    monkeypatch.setenv("GUARD_MODEL_ROOT", str(tmp_path))
    client = TestClient(app)
    resp = client.post("/api/v1/network/analyze", json={"flows": [{"x": 0.0}]}, headers={"X-Guard-Demo-Key": "invalid"})
    assert resp.status_code == 401


def test_network_endpoint_rejects_bad_feature_schema(monkeypatch, tmp_path):
    from backend.services import network_service

    class MockEngine:
        feature_names = ["a", "b"]
        def analyze(self, matrix):
            return [{"predicted_class": "BENIGN", "alert": False} for _ in matrix]

    monkeypatch.setenv("GUARD_DEMO_API_KEY", "long-development-only-secret")
    monkeypatch.setenv("GUARD_MODEL_ROOT", str(tmp_path))
    monkeypatch.setattr(network_service, "_ensemble_for", lambda _: MockEngine())
    client = TestClient(app)
    response = client.post("/api/v1/network/analyze", json={"flows": [{"a": 0.0}]}, headers={"X-Guard-Demo-Key": "long-development-only-secret"})
    assert response.status_code == 422
    valid = client.post("/api/v1/network/analyze", json={"flows": [{"a": 0.0, "b": 1.0}]}, headers={"X-Guard-Demo-Key": "long-development-only-secret"})
    assert valid.status_code == 200
    assert valid.json()["model_status"] == "frozen_offline_research"

def test_tree_attribution_additivity_with_synthetic_data():
    xgb = pytest.importorskip("xgboost")
    from ml.explainability.attributions import explain_xgboost
    rng = np.random.default_rng(42)
    x = rng.normal(size=(160, 3)).astype(np.float32)
    y = np.digitize(x[:, 0] + 0.5 * x[:, 1], [-0.4, 0.4]).astype(np.int32)
    model = xgb.XGBClassifier(n_estimators=6, max_depth=2, n_jobs=1, random_state=42)
    model.fit(x, y)
    names = ['bytes', 'duration', 'packets']
    explanations = explain_xgboost(model, x[:5], names, ['BENIGN', 'DDOS', 'PORT_SCAN'], top_k=2)
    assert len(explanations) == 5
    assert all(len(item['contributions']) == 2 for item in explanations)
    assert all(np.isfinite(item['predicted_class_margin']) for item in explanations)
    with pytest.raises(ValueError):
        explain_xgboost(model, x[:2], names[::-1], ['BENIGN'], top_k=0)


def test_dataset_audit_detects_leakage_without_reading_real_test():
    pd = pytest.importorskip("pandas")
    from ml.evaluation.audit import audit_splits, binary_detection_summary
    train = pd.DataFrame({"f1": [1.0, 2.0], "f2": [1.0, 2.0], "Label": ["BENIGN", "DDOS"]})
    val = pd.DataFrame({"f1": [3.0], "f2": [3.0], "Label": ["DDOS"]})
    audit = audit_splits({"train": train, "validation": val}, ["f1", "f2"])
    assert audit.pairwise_duplicate_fingerprints["train__validation"] == 0
    val.loc[0, "f1"] = 2.0
    val.loc[0, "f2"] = 2.0
    leaked = audit_splits({"train": train, "validation": val}, ["f1", "f2"])
    assert leaked.pairwise_duplicate_fingerprints["train__validation"] == 1
    summary = binary_detection_summary(["BENIGN", "DDOS"], ["DDOS", "BENIGN"])
    assert summary["false_positives"] == summary["false_negatives"] == 1


def test_phase_2e_preprocessing_and_checkpoint_contract():
    pd = pytest.importorskip("pandas")
    torch = pytest.importorskip("torch")
    from sklearn.preprocessing import RobustScaler
    from ml.network_inference import (
        GuardAutoencoder, signed_log_preprocess, unwrap_autoencoder_checkpoint,
    )

    names = ["Flow Duration", "Destination Port"]
    original = pd.DataFrame([[1., 80.], [4., 443.], [7., 8080.]], columns=names)
    scaler = RobustScaler(quantile_range=(25, 75)).fit(original)
    transformed = signed_log_preprocess(original, scaler)
    expected = scaler.transform(original.astype(np.float64))
    expected = (np.sign(expected) * np.log1p(np.abs(expected))).astype(np.float32)
    np.testing.assert_array_equal(transformed, expected)
    assert transformed.dtype == np.float32
    model = GuardAutoencoder.build(70)
    state = model.state_dict()
    for wrapper in (state, {"model_state_dict": state}, {"state_dict": state},
                    {"model_state": state}, {"model": state}):
        restored = GuardAutoencoder.build(70)
        restored.load_state_dict(unwrap_autoencoder_checkpoint(wrapper), strict=True)
        with torch.inference_mode():
            assert restored(torch.zeros((2, 70))).shape == (2, 70)
    with pytest.raises(ValueError):
        unwrap_autoencoder_checkpoint(None)


def test_phase_2e_preprocessing_rejects_invalid_values():
    pd = pytest.importorskip("pandas")
    from sklearn.preprocessing import RobustScaler
    from ml.network_inference import signed_log_preprocess
    data = pd.DataFrame({"f": [0.0, 10.0, 20.0]})
    scaler = RobustScaler().fit(data)
    bad = pd.DataFrame({"f": [float("inf")]})
    with pytest.raises(ValueError):
        signed_log_preprocess(bad, scaler)



def test_dashboard_has_accessible_workflow_structure():
    client = TestClient(app)
    page = client.get("/").text
    for marker in (
        'id="network-form"', 'id="network-schema-button"', 'id="network-template-button"',
        'id="network-result"', 'id="network-json"', 'id="network-file"',
        'id="soc-filters"', 'id="soc-key"', 'id="soc-list"',
        'id="soc-investigation-form"', 'id="soc-report"',
        'id="soc-status-filter"', 'id="soc-severity-filter"',
        'id="soc-from"', 'id="soc-to"', 'id="soc-risk-min"', 'id="soc-risk-max"',
        'id="soc-sort"', 'id="soc-direction"', 'id="soc-reset-filters"',
        'id="soc-export-csv"', 'id="soc-evidence-json"',
        'id="soc-export-notes"', 'id="soc-audit-verify"',
        'id="capture-form"', 'id="capture-file"', 'id="capture-start"',
        'id="capture-progress"', 'id="capture-stage"', 'id="capture-results"',
        'id="capture-features-form"', 'id="capture-features-file"',
        'id="capture-features-ack"', 'id="capture-feature-results"',
        'id="capture-compatibility-check"', 'id="capture-compatibility-result"',
        'id="fraud-form"', 'id="intelligence-form"', 'id="incident-form"',
        'id="api-status"', 'id="health-metric"', 'id="ml-metric"',
        'id="api-indicator"', 'id="today-label"',
        'id="fraud-result"', 'id="intel-results"', 'id="incident-result"',
        'href="/docs"', 'data-panel="overview"', 'data-panel="fraud"',
        'data-panel="intelligence"', 'data-panel="incident"', 'data-panel="network"',
        'data-panel="soc"', 'data-panel="ingestion"',
    ):
        assert marker in page
    assert "THE GUARD" in page
    assert 'id="tool-index"' in page
    assert 'class="hub-visual-grid"' in page
    assert 'href="#network"' in page
    assert 'href="#soc"' in page
    assert 'href="#ingestion"' in page
    assert 'href="#fraud"' in page
    assert 'href="#intelligence"' in page
    assert 'href="#incident"' in page
    css = client.get("/styles.css")
    assert css.status_code == 200
    assert ".hub-timeline-chart" in css.text
    assert ".hub-tool-links" in css.text
    assert ".network-detection" in css.text
    assert ".soc-alert-row" in css.text
    assert ".soc-advanced-grid" in css.text
    assert ".soc-evidence" in css.text
    assert ".capture-progress-area" in css.text
    assert ".capture-parity-status" in css.text
    assert "@media(prefers-reduced-motion:reduce)" in css.text
    assert "prefers-reduced-motion" in css.text
    js = client.get("/app.js")
    assert js.status_code == 200
    assert "hashchange" in js.text
    assert "showView" in js.text
    assert "tool-index" in js.text
    assert "loadNetworkSchema" in js.text
    assert "networkRequest" in js.text
    assert "refreshSoc" in js.text
    assert "openSocAlert" in js.text
    assert "socFilters" in js.text
    assert "/api/v1/soc/alerts/export/csv" in js.text
    assert "/evidence" in js.text
    assert "/audit" in js.text
    assert "captureRequest" in js.text
    assert "model_inference_permitted" in js.text
    assert "renderCaptureSummary" in js.text
    assert "/api/v1/ingestion/compatibility" in js.text



def test_network_schema_and_demo_key_security(monkeypatch, tmp_path):
    from backend.services import network_service

    class MockFrozen:
        config_sha256 = "synthetic-contract"

    class MockEngine:
        feature_names = ["a", "b"]
        frozen_fusion = MockFrozen()

        def analyze(self, matrix):
            return [{"alert": False, "risk_score": 0.1, "severity": "LOW",
                     "reported_label": "NO_ALERT"} for _ in matrix]

    monkeypatch.setenv("GUARD_DEMO_API_KEY", "local-only-strong-development-key")
    monkeypatch.setenv("GUARD_MODEL_ROOT", str(tmp_path))
    monkeypatch.setattr(network_service, "_ensemble_for", lambda _: MockEngine())
    client = TestClient(app)
    url = "/api/v1/network/schema"
    assert client.get(url).status_code == 401
    assert client.get(url, headers={"X-Guard-Demo-Key": "incorrect"}).status_code == 401
    headers = {"X-Guard-Demo-Key": "local-only-strong-development-key"}
    schema = client.get(url, headers=headers)
    assert schema.status_code == 200
    assert schema.json()["ordered_features"] == ["a", "b"]
    assert schema.json()["configuration_sha256"] == "synthetic-contract"
    response = client.post("/api/v1/network/analyze", headers=headers,
                           json={"flows": [{"a": 0, "b": 2}]})
    assert response.status_code == 200
    assert response.json()["detections"][0]["alert"] is False
    assert response.json()["fusion"] == "pinned_phase_2g_v2"
    too_many = client.post("/api/v1/network/analyze", headers=headers,
                           json={"flows": [{"a": 0, "b": 1}] * 11})
    assert too_many.status_code == 422
    wrong_feature = client.post("/api/v1/network/analyze", headers=headers,
                                json={"flows": [{"a": 0, "z": 1}]})
    assert wrong_feature.status_code == 422
    for bad in (True, "1.0"):
        invalid = client.post("/api/v1/network/analyze", headers=headers,
                              json={"flows": [{"a": bad, "b": 1}]})
        assert invalid.status_code == 422, "Coerced feature types must be rejected"


def test_readiness_never_claims_production(monkeypatch, tmp_path):
    client = TestClient(app)
    monkeypatch.setenv("GUARD_MODEL_ROOT", str(tmp_path))
    monkeypatch.setenv("GUARD_DEMO_API_KEY", "local-only-strong-development-key")
    status = client.get("/readiness").json()
    assert status["network_ml"] == "configured_research_only"
    assert status["production_ready"] is False
