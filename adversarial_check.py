"""
adversarial_check.py - can an attacker fool our system? We try two attacks
on our own data and report what happened, good or bad.

ATTACK A - EVASION (attacker changes the link so it looks safe)
   Defense: "adversarial training" = also train on attacked phishing links.
   We also test an UNSEEN trick the defense never trained on.

ATTACK B - POISONING (attacker sneaks bad labels into the training data)
   We flip some phishing labels to "safe" before training.
"""
import json

import joblib
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from sklearn.metrics import f1_score, recall_score

from attacks import COMBO_ATTACKS, SINGLE_ATTACKS, attack_three
from common import MODELS, RESULTS, SEED, load_split
from features import features_df, rule_score
from train_eval import make_rf


def main():
    train, test, X_train, X_test, _ = load_split()
    y_train, y_test = train["label"].values, test["label"].values
    rule_t = json.load(open(MODELS / "rule.json"))["threshold"]
    rf = joblib.load(MODELS / "rf.joblib")

    # ---------- DEFENSE: adversarial training ----------
    # add attacked copies of every training phishing link (label stays "phishing")
    phish_train = train[train["label"] == 1]["url"].tolist()
    extra_urls, extra_labels = [], []
    for fn in [SINGLE_ATTACKS["https_trick"], SINGLE_ATTACKS["calm_words"],
               SINGLE_ATTACKS["tidy_host"], attack_three]:
        extra_urls += [fn(u) for u in phish_train]
        extra_labels += [1] * len(phish_train)
    X_aug = pd.concat([X_train, features_df(extra_urls)], ignore_index=True)
    y_aug = np.concatenate([y_train, extra_labels])
    hardened = make_rf().fit(X_aug, y_aug)
    joblib.dump(hardened, MODELS / "hardened_rf.joblib")

    predictors = {
        "baseline_rule": lambda X: (rule_score(X) >= rule_t).astype(int),
        "random_forest": lambda X: rf.predict(X),
        "hardened_rf": lambda X: hardened.predict(X),
    }

    def evaluate(attack_fn):
        """Attack ONLY the phishing links in the test set, then measure."""
        urls = [attack_fn(u) if y == 1 else u for u, y in zip(test["url"], y_test)] if attack_fn else test["url"].tolist()
        X = features_df(urls)
        out = {}
        for name, predict in predictors.items():
            pred = predict(X)
            out[name] = {"recall": round(float(recall_score(y_test, pred)), 4),
                         "f1": round(float(f1_score(y_test, pred)), 4)}
        return out, urls

    results = {"no_attack": evaluate(None)[0]}
    all_attacks = {**SINGLE_ATTACKS, **COMBO_ATTACKS}
    attacked_urls = {}
    for name, fn in all_attacks.items():
        results[name], attacked_urls[name] = evaluate(fn)

    print(f"{'attack':22s}" + "".join(f"{m:>26s}" for m in predictors))
    for name, res in results.items():
        print(f"{name:22s}" + "".join(f"   recall={res[m]['recall']:.3f} f1={res[m]['f1']:.3f}" for m in predictors))

    # ---------- examples: links the forest first caught, then missed ----------
    ex = []
    probs = rf.predict_proba(X_test)[:, 1]
    after = rf.predict_proba(features_df(attacked_urls["tricks 1+2+3"]))[:, 1]
    for i in np.where((y_test == 1) & (probs > 0.9) & (after < 0.5))[0][:5]:
        ex.append({"before": test["url"][i], "after": attacked_urls["tricks 1+2+3"][i],
                   "rf_prob_before": round(float(probs[i]), 3), "rf_prob_after": round(float(after[i]), 3)})
    pd.DataFrame(ex).to_csv(RESULTS / "attack_examples.csv", index=False)
    print("\nExample (caught -> missed after tricks 1+2+3):")
    for e in ex[:3]:
        print(" ", e["before"], "->", e["after"], e["rf_prob_before"], "->", e["rf_prob_after"])

    # ---------- ATTACK B: label-flipping poisoning ----------
    # B1 random: flip a share of ALL phishing labels.
    # B2 targeted: the attacker only flips labels of ONE kind of phishing
    #    (links that fake a famous brand), like sending fake "this is safe" reports.
    rng = np.random.RandomState(SEED)
    phish_idx = np.where(y_train == 1)[0]
    brand_idx = np.where((y_train == 1) & (X_train["fake_brand"].values == 1))[0]
    brand_test = (y_test == 1) & (X_test["fake_brand"].values == 1)
    poison = {"random": {}, "targeted": {}}
    for pct in (0, 10, 30, 50, 80):
        for kind, pool in (("random", phish_idx), ("targeted", brand_idx)):
            y_bad = y_train.copy()
            flip = rng.choice(pool, size=int(len(pool) * pct / 100), replace=False)
            y_bad[flip] = 0
            pred = make_rf().fit(X_train, y_bad).predict(X_test)
            poison[kind][f"{pct}%"] = {
                "recall": round(float(recall_score(y_test, pred)), 4),
                "f1": round(float(f1_score(y_test, pred)), 4),
                "recall_on_fake_brand_phishing": round(float(recall_score(y_test[brand_test], pred[brand_test])), 4)}
    print("\nPoisoning: share of labels flipped from 'phishing' to 'safe' in the training data")
    for kind in poison:
        for k, v in poison[kind].items():
            print(f"  {kind:8s} {k:4s} overall recall={v['recall']:.3f} f1={v['f1']:.3f}  "
                  f"recall on fake-brand phishing={v['recall_on_fake_brand_phishing']:.3f}")

    json.dump({"evasion": results, "poisoning": poison}, open(RESULTS / "adversarial.json", "w"), indent=2)

    # ---------- chart ----------
    names = ["no_attack", "tricks 1+2+3", "camouflage (unseen)", "all four tricks"]
    labels = ["No attack", "Tricks 1+2+3\n(trained on)", "Camouflage\n(NEW trick)", "All four"]
    fig, ax = plt.subplots(figsize=(9, 4.5))
    width = 0.26
    colors = {"baseline_rule": "#94A3B8", "random_forest": "#0F766E", "hardened_rf": "#F59E0B"}
    for k, m in enumerate(predictors):
        vals = [results[n][m]["recall"] for n in names]
        bars = ax.bar(np.arange(len(names)) + (k - 1) * width, vals, width, label=m.replace("_", " "), color=colors[m])
        ax.bar_label(bars, fmt="%.2f", fontsize=8)
    ax.set_xticks(range(len(names)), labels)
    ax.set_ylabel("Recall (share of phishing caught)")
    ax.set_ylim(0, 1.1)
    ax.set_title("How many phishing links are still caught after the attack?")
    ax.legend()
    fig.tight_layout()
    fig.savefig(RESULTS / "adversarial_recall.png", dpi=150)
    plt.close(fig)


if __name__ == "__main__":
    main()