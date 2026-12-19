from app.evaluate_dataset import evaluate


def test_synthetic_evaluation_dataset_has_100_cases():
    result = evaluate()
    assert result["sample_count"] == 100
    assert result["synthetic_dataset"] is True
    assert 0.0 <= result["recall"] <= 1.0
    assert 0.0 <= result["false_positive_rate"] <= 1.0
    assert result["mean_rule_engine_latency_ms"] >= 0
