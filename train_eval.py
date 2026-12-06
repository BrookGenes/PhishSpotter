"""
train_eval.py - trains the BASELINE (a simple rule) and the MAIN MODEL
(Random Forest), tests both on the SAME test set, and saves the results.

Test data is only used at the very end to measure. It is never used to
train or to choose settings.
"""
import json

import joblib
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (confusion_matrix, f1_score, precision_score,
                             recall_score)

from common import MODELS, RESULTS, SEED, load_split
from features import FEATURE_NAMES, rule_score


def scores(y_true, y_pred):
    return {
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
        "f1": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
        "confusion_matrix": confusion_matrix(y_true, y_pred, labels=[0, 1]).tolist(),
    }


def make_rf():
    """The main model. Settings are fixed in advance (not tuned on test data)."""
    return RandomForestClassifier(n_estimators=200, min_samples_leaf=2,
                                  class_weight="balanced", random_state=SEED, n_jobs=1)


def main():
    train, test, X_train, X_test, shared = load_split()
    y_train, y_test = train["label"].values, test["label"].values

    # ---- data facts (for the video and README) ----
    info = {
        "total": int(len(train) + len(test)),
        "train_size": int(len(train)), "test_size": int(len(test)),
        "train_phish_pct": round(float(y_train.mean() * 100), 1),
        "test_phish_pct": round(float(y_test.mean() * 100), 1),
        "test_safe": int((y_test == 0).sum()), "test_phish": int((y_test == 1).sum()),
        "websites_shared_between_train_and_test": int(shared),
    }
    print("DATA:", info)

    # ---- BASELINE: simple rule. Pick the red-flag limit on TRAIN data only ----
    train_score = rule_score(X_train)
    best_t = max(range(1, 9), key=lambda t: f1_score(y_train, (train_score >= t).astype(int)))
    rule_pred = (rule_score(X_test) >= best_t).astype(int)
    print(f"Rule: call it phishing when red flags >= {best_t}")

    # ---- MAIN MODEL: Random Forest ----
    rf = make_rf().fit(X_train, y_train)
    rf_prob = rf.predict_proba(X_test)[:, 1]
    rf_pred = (rf_prob >= 0.5).astype(int)

    metrics = {"data": info, "rule_threshold": int(best_t),
               "baseline_rule": scores(y_test, rule_pred),
               "random_forest": scores(y_test, rf_pred)}
    for name in ("baseline_rule", "random_forest"):
        m = metrics[name]
        print(f"{name:14s} precision={m['precision']:.3f} recall={m['recall']:.3f} f1={m['f1']:.3f}  cm={m['confusion_matrix']}")

    # ---- save models ----
    joblib.dump(rf, MODELS / "rf.joblib")
    json.dump({"threshold": int(best_t)}, open(MODELS / "rule.json", "w"))

    # ---- chart 1: confusion matrices ----
    fig, axes = plt.subplots(1, 2, figsize=(9, 4))
    for ax, (title, key) in zip(axes, [("Baseline rule", "baseline_rule"), ("Random Forest", "random_forest")]):
        cm = np.array(metrics[key]["confusion_matrix"])
        ax.imshow(cm, cmap="Blues")
        ax.set_title(title)
        ax.set_xticks([0, 1], ["Safe", "Phishing"])
        ax.set_yticks([0, 1], ["Safe", "Phishing"])
        ax.set_xlabel("Model said")
        ax.set_ylabel("Truth")
        for i in range(2):
            for j in range(2):
                ax.text(j, i, cm[i, j], ha="center", va="center",
                        color="white" if cm[i, j] > cm.max() / 2 else "black", fontsize=16)
    fig.tight_layout()
    fig.savefig(RESULTS / "confusion_matrices.png", dpi=150)
    plt.close(fig)

    # ---- chart 2: what the forest looks at ----
    imp = pd.Series(rf.feature_importances_, index=FEATURE_NAMES).sort_values().tail(10)
    fig, ax = plt.subplots(figsize=(7, 4))
    imp.plot.barh(ax=ax, color="#0F766E")
    ax.set_title("Top 10 clues the Random Forest uses")
    fig.tight_layout()
    fig.savefig(RESULTS / "feature_importance.png", dpi=150)
    plt.close(fig)
    metrics["top_features"] = {k: round(float(v), 3) for k, v in imp.iloc[::-1].items()}

    # ---- error analysis: list every mistake, most confident ones first ----
    out = test.copy()
    out["rf_phish_probability"] = rf_prob.round(3)
    out["rf_said"] = rf_pred
    out["rule_flags"] = rule_score(X_test).values
    wrong = out[out["label"] != out["rf_said"]].copy()
    wrong["error_type"] = np.where(wrong["label"] == 1, "missed phishing (false negative)",
                                   "false alarm (false positive)")
    wrong["confidence_in_wrong_answer"] = np.where(wrong["label"] == 1, 1 - wrong["rf_phish_probability"],
                                                   wrong["rf_phish_probability"])
    wrong = wrong.sort_values("confidence_in_wrong_answer", ascending=False)
    wrong.to_csv(RESULTS / "errors.csv", index=False)
    print(f"\nRF made {len(wrong)} mistakes. Most confident ones:")
    for kind in ("missed phishing (false negative)", "false alarm (false positive)"):
        print(f"--- {kind}")
        print(wrong[wrong["error_type"] == kind].head(3)[["url", "rf_phish_probability"]].to_string(index=False))
    metrics["num_false_negatives"] = int((wrong["label"] == 1).sum())
    metrics["num_false_positives"] = int((wrong["label"] == 0).sum())

    json.dump(metrics, open(RESULTS / "metrics.json", "w"), indent=2)


if __name__ == "__main__":
    main()