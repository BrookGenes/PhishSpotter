# Dataset: `phish_urls.csv`

| Item | Value |
|---|---|
| Source | **Synthetic.** Made by `src/make_data.py` (seed 42). No real web page is used or visited. |
| License | Data: CC0 (public domain). Code: MIT. |
| Size | 10,000 links (columns: `url`, `label`) |
| Balance | 8,000 safe (80%) and 2,000 phishing (20%) |
| Train / test | 6,918 / 3,082 links, split **by website** so no website is in both |
| Personal data | None. All names are random word mixes. |

Phishing links are built from 8 common styles (fake brand in the sub-domain, brand + hyphen,
IP address, hacked normal-looking site, look-alike typo, '@' trick, random sub-domains, and
"clean looking" links with almost no clues). Safe links include honest login pages, real brand
sites, long tracking links and one test-server link, so the task is not too easy.

Re-create the file any time with `python src/make_data.py` (it comes out identical).
