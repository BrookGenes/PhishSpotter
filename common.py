"""common.py - shared paths, the fixed seed, and the train/test split."""
from pathlib import Path

import pandas as pd
from sklearn.model_selection import GroupShuffleSplit

from features import features_df, registered_domain, parse

SEED = 42
ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data" / "phish_urls.csv"
MODELS = ROOT / "models"
RESULTS = ROOT / "results"
MODELS.mkdir(exist_ok=True)
RESULTS.mkdir(exist_ok=True)


def load_split():
    """Load the data and split it 70/30 BY WEBSITE (registered domain).

    Why by website? If pages from the same site were in both train and test,
    the model could just remember the site. That would be 'leakage'.
    """
    df = pd.read_csv(DATA)
    groups = df["url"].map(lambda u: registered_domain(parse(u)[0]))
    splitter = GroupShuffleSplit(n_splits=1, test_size=0.30, random_state=SEED)
    train_idx, test_idx = next(splitter.split(df, df["label"], groups))
    train = df.iloc[train_idx].reset_index(drop=True)
    test = df.iloc[test_idx].reset_index(drop=True)
    shared = set(groups.iloc[train_idx]) & set(groups.iloc[test_idx])
    X_train, X_test = features_df(train["url"]), features_df(test["url"])
    return train, test, X_train, X_test, len(shared)