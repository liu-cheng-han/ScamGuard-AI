"""
離線風險引擎評估器。此指標只反映指定資料集與規則引擎，不代表真實世界表現。
執行：python -m app.evaluate_dataset
"""
import json
import time
from pathlib import Path

from app.risk_engine import evaluate_scam_risk


def evaluate(path: str | None = None) -> dict:
    dataset_path = Path(path) if path else (
        Path(__file__).resolve().parent.parent / "evaluation" / "dataset.json"
    )
    dataset = json.loads(dataset_path.read_text(encoding="utf-8"))
    items = dataset["items"]
    true_positive = false_negative = false_positive = true_negative = 0
    durations = []

    for item in items:
        started = time.perf_counter()
        result = evaluate_scam_risk(
            item["text"],
            item.get("in_165", False),
            item.get("age_days"),
            {"scam_confidence": item.get("ai_confidence", 0.0)},
        )
        durations.append((time.perf_counter() - started) * 1000)
        predicted_scam = result["light"] != "GREEN"
        actual_scam = item["label"] == "scam"
        if predicted_scam and actual_scam:
            true_positive += 1
        elif not predicted_scam and actual_scam:
            false_negative += 1
        elif predicted_scam and not actual_scam:
            false_positive += 1
        else:
            true_negative += 1

    recall = true_positive / (true_positive + false_negative) if (
        true_positive + false_negative
    ) else 0.0
    false_positive_rate = false_positive / (
        false_positive + true_negative
    ) if (false_positive + true_negative) else 0.0
    return {
        "dataset": str(dataset_path),
        "synthetic_dataset": "Synthetic" in dataset.get("description", ""),
        "sample_count": len(items),
        "true_positive": true_positive,
        "false_negative": false_negative,
        "false_positive": false_positive,
        "true_negative": true_negative,
        "recall": round(recall, 4),
        "false_positive_rate": round(false_positive_rate, 4),
        "mean_rule_engine_latency_ms": round(
            sum(durations) / len(durations), 4
        ) if durations else 0.0,
        "latency_scope": "Local risk_engine only; excludes LINE, Gemini, WHOIS and network time.",
    }


if __name__ == "__main__":
    print(json.dumps(evaluate(), ensure_ascii=False, indent=2))
