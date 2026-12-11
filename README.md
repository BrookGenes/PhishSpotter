# PhishSpotter: can a computer tell a fake link from a real one?

A small machine-learning system that reads a web link (URL) and decides if it looks like **phishing**
(a fake link made to steal passwords or money). It has an **interactive web demo**, a comparison between a
**simple rule** and a **Random Forest**, and a real **attack-and-defense test**.

> Final project, 50 points. Video: `[PASTE VIDEO LINK HERE]`

---

## 1. Quick start

You need **Python 3.12** (tested) and about 1 minute.

```bash
# 1. get the code, then go into the folder
cd phishspotter

# 2. (recommended) make a clean environment
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate

# 3. install the exact package versions
pip install -r requirements.txt

# 4. THE command that reproduces all results (about 20 seconds)
python run_all.py

# 5. start the interactive demo, then open http://127.0.0.1:5000
python src/app.py
```

`run_all.py` runs three scripts, in order, with no manual edits:
`make_data.py` → `train_eval.py` → `adversarial_check.py`.
Every random step uses **seed 42**, so you get the same numbers as the video (checked: two runs from
scratch gave byte-identical result files).

Optional quick tests: `python -m unittest discover tests`

## 2. Project map

```
run_all.py                 one command: data -> train -> evaluate -> attack
src/make_data.py           builds the synthetic dataset (data/phish_urls.csv)
src/features.py            URL text -> 25 numbers  +  the simple RULE (baseline)
src/common.py              seed, paths, train/test split by website
src/train_eval.py          baseline vs Random Forest, metrics, charts, error list
src/attacks.py             the attacker's tricks (evasion)
src/adversarial_check.py   attacks, defense (adversarial training), poisoning
src/app.py + templates/    interactive web demo (Flask)
results/                   metrics.json, adversarial.json, errors.csv, charts (PNG)
data/                      phish_urls.csv + README_DATA.md
```

## 3. Problem and threat model

* **Attacker:** a scammer who sends fake links (email, text, social media) that copy a trusted brand.
* **Attacker's goal:** get people to type passwords or card numbers on a fake page, and avoid being blocked.
* **What we protect:** the **user's accounts and money**. A second asset is the **checker itself**
  (the attacker may try to fool it or poison the data it learns from).
* **Attacker's power (assumed):** can write any link text they like, can get free https certificates,
  and may know which clues we look at (a "white-box" attacker). They **cannot** change our code.
* **Our defender job:** read only the **text** of a link and warn the user. We never open the link.

## 4. Data

| Item | Value |
|---|---|
| Source | Synthetic, made by `src/make_data.py` (nothing downloaded, no real site visited) |
| License | Data CC0, code MIT |
| Size | 10,000 links: 8,000 safe (80%), 2,000 phishing (20%) |
| Split | 70% train (6,918) / 30% test (3,082). Test has 611 phishing (19.8%) |
| Leakage control | Split **by website** (registered domain): 0 websites appear in both sets. Duplicates removed. Test data is never used to train or to pick settings. |

Why synthetic? Real phishing lists change daily and point to live dangerous sites. Made-up links are safe,
free to share and exactly repeatable. **Honest warning:** synthetic data is cleaner than the real
internet, so real-world scores would be lower (see section 8).

## 5. Methods

* **Features (25):** length, dots, hyphens, digits, https or not, IP address, '@' sign, cheap domain ending,
  scary words (login, verify...), "famous brand name but not the real brand", letters mixed with numbers
  (like `paypa1`), path depth, query size, randomness (entropy) of the name, and more. See `src/features.py`.
* **Baseline (simple rule):** count 8 red flags. Say "phishing" if there are **2 or more**
  (the limit was chosen on **training** data only).
* **Main model (Random Forest):** 200 decision trees vote. Chosen because it works well on small tables of
  numbers, needs no scaling, handles yes/no and number features together, and shows which clues matter.
  Settings were fixed in advance (not tuned on the test set).
* **Hardened Random Forest:** the same model, but trained also on attacked copies of phishing links.

## 6. Results (same test set for every model)

| Model | Precision | Recall | F1 | Confusion matrix [[TN, FP], [FN, TP]] |
|---|---|---|---|---|
| Baseline rule | 0.782 | 0.517 | 0.623 | [[2383, 88], [295, 316]] |
| **Random Forest** | **0.900** | **0.962** | **0.930** | [[2406, 65], [23, 588]] |

* Accuracy is not used alone: 80% of links are safe, so "always say safe" would already score 80%.
* **Precision** = of the links we flagged, how many were really phishing. **Recall** = of the real phishing, how many we caught.
* Top clues: scary words in the path, fake brand name, script file ending (.php), path length.

**Error analysis** (full list in `results/errors.csv`): 88 mistakes = 65 false alarms + 23 missed phishing.
* *Missed:* `https://gamesummit.com/blog/2022/04/easy-bright-alpha-coast` (phishing, forest said 1.4% phishing).
  A hacked blog page: the **text has no clue at all**. No text-only model can catch it.
* *False alarm:* `http://koalastudy.edu/signin` (safe, forest said 89% phishing). An honest sign-in page,
  but it uses `http` and has the word "signin", so it looks like the attackers' pages.

## 7. Adversarial check (a real attack, measured)

We attack **only the phishing links in the test set** (our own made-up data, in our own lab).

**Attack A: evasion.** The attacker rewrites the link: (1) switch to https, (2) swap scary words for calm
words, (3) remove hyphens and digits from the name, (4) *camouflage*: hide the page under a normal blog path.

| Recall (phishing caught) | Rule | Random Forest | Hardened RF |
|---|---|---|---|
| No attack | 0.52 | 0.96 | 0.95 |
| Tricks 1+2+3 | 0.12 | **0.57** | **0.92** |
| Camouflage (new trick) | 0.55 | 0.72 | 0.72 |
| All four tricks | 0.18 | 0.52 | 0.64 |

* The attack **works**: the Random Forest drops from 96% to 57% recall. The simple rule almost collapses (12%).
* **Defense = adversarial training** (train on attacked copies). It brings recall back to 92% for tricks 1+2+3
  and costs almost nothing on clean data (F1 0.930 → 0.934).
* **But the defense failed on a new trick.** Camouflage was never in training, and the hardened model is
  no better (0.72 vs 0.72). With all four tricks it catches only 64%. Defenses only cover the attacks we
  thought of.

**Attack B: data poisoning** (attacker flips "phishing" labels to "safe" in the training data).

| Share of labels flipped | 0% | 10% | 30% | 50% | 80% |
|---|---|---|---|---|---|
| Random flips: overall recall | 0.96 | 0.96 | 0.94 | 0.91 | 0.45 |
| Targeted flips (fake-brand links only): recall on those links | 1.00 | 1.00 | 1.00 | 0.96 | 0.37 |

The forest is fairly tough against small amounts of bad labels, but an attacker who controls most labels
of one kind of phishing can almost hide that kind completely.

## 8. Limits and ethics

* **Where it fails:** phishing with no clue in the text (hacked real sites); honest pages that look "busy"
  or use `http`; brand tricks it does not know (like `rn` instead of `m`); every new attacker trick.
* **Synthetic data:** the real internet is messier. Our scores are probably **too high**. We built the
  data ourselves, so the model may learn *our* patterns. (We even found one such shortcut early on: with
  our first data version, phishing never used blog paths, so the model learned "blog path = safe", and
  camouflage got recall to 0. We made the data more realistic and kept the lesson.)
* **Who can be harmed by a wrong answer:**
  a *missed* phishing link can cost someone money or their account;
  a *false alarm* can block an honest small business or make users ignore warnings.
* **Bias:** we treat cheap domain endings (.xyz, .top ...) as risky. Honest small sites that use them
  would be flagged more often.
* **Misuse:** an attacker could use the demo's "attacker's tricks" button, or `attacks.py`, to test and
  improve fake links. The tricks are simple, well known and only change text, but this is dual-use.
  The tool never visits links, collects no personal data, and is for learning only.
* **Not a real security product.** Use real tools and think before you click.

## 9. Team contributions

*(Edit this table. Every member must be able to explain their own part. Delete extra rows.)*

| Member | Contribution |
|---|---|
| `[Name 1]` | Problem + threat model, data generator (`make_data.py`), video part 1-2 |
| `[Name 2]` | Features, baseline, Random Forest, evaluation (`features.py`, `train_eval.py`), video part 3, 5 |
| `[Name 3]` | Attacks, defense, poisoning, web demo (`attacks.py`, `adversarial_check.py`, `app.py`), video part 4, 6 |

## 10. Sources, outside code and AI tools

**Outside code and libraries** (installed with `pip`, none copied):
scikit-learn (Pedregosa et al., 2011, *JMLR* 12:2825–2830), pandas, NumPy, matplotlib, joblib, Flask.

**Ideas cited:**
* Breiman, L. (2001). Random Forests. *Machine Learning*, 45(1), 5–32.
* URL clues for phishing (IP address, '@', long links, brand names in sub-domains) come from common public
  security advice. `[ADD the 1-2 pages or class notes you really used, for example a CISA or APWG guide]`
* Adversarial training idea: training on attacked examples so a model learns to resist them (general
  machine-learning practice). `[ADD your course notes or reading if you used one]`

**AI tools used** (`[EDIT so this is 100% true for your team]`):
* **Claude (Anthropic AI assistant)** helped design the project, wrote the first draft of the code, README,
  slides and video script. The team ran all the code, checked the numbers, and takes responsibility for
  every line.

**No secrets:** there are no passwords, API keys or tokens in any file, and none were ever committed.
There is no personal data: every link in the dataset is made up.
