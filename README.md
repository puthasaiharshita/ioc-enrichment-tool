# IOC Enrichment Tool

A Python tool that takes a list of indicators of compromise (IPs, domains, file hashes), checks them against VirusTotal and AbuseIPDB, and saves a verdict for each one in a CSV file.

I built this as part of my SOC analyst learning path to practice working with APIs, JSON, and threat intelligence.

## Why I built it

When an alert contains an IP, domain, or hash, an analyst has to find out whether it is dangerous. Checking each one by hand on a website is slow. This tool does the first check for a whole list at once.

## How it works

1. Reads indicators from `iocs.txt`, one per line.
2. Detects the type of each one (IP, domain, MD5, SHA1, SHA256) using regex.
3. Asks VirusTotal about every indicator, and AbuseIPDB about IPs only.
4. Applies simple rules to give a verdict: MALICIOUS, SUSPICIOUS, CLEAN, or UNKNOWN.
5. Waits 16 seconds between lookups to stay within the free VirusTotal limit.
6. Saves everything to `results.csv`.

## Verdict rules

These are simple thresholds I chose myself, not an industry standard.

| Verdict | Rule |
|---|---|
| MALICIOUS | VirusTotal malicious engines >= 5, or AbuseIPDB score >= 75 |
| SUSPICIOUS | VirusTotal malicious engines 1-4, or any suspicious engines, or AbuseIPDB score 25-74 |
| CLEAN | Data found and no rule above triggered |
| UNKNOWN | No data from any service |

## Setup

1. Install the packages:

```
   python -m pip install -r requirements.txt
```

2. Get free API keys from VirusTotal and AbuseIPDB.
3. Copy `.env.example` to a new file named `.env` and put your keys in it.
4. Add indicators to `iocs.txt`, then run:

```
   python ioc_tool.py
```

The `.env` file is listed in `.gitignore`, so keys are never uploaded.

## Sample run

I tested it on 5 indicators:

| Indicator | Verdict | Notes |
|---|---|---|
| 8.8.8.8 | CLEAN | Google DNS |
| 1.1.1.1 | CLEAN | Cloudflare DNS |
| google.com | SUSPICIOUS | 1 engine out of about 62 flagged it, probably a false positive |
| example.com | CLEAN | |
| 44d88612fea8a8f36de82e1278abb02f | MALICIOUS | EICAR test file, flagged by 66 engines |

The google.com result shows why a verdict is only a first pass. A human should still review it.

## Project structure

```
ioc-enrichment-tool/
├── ioc_tool.py        main tool
├── iocs.txt           input list
├── results.csv        sample output
├── requirements.txt
├── .env.example       key names with placeholder values
├── .gitignore
└── practice/          my API practice scripts
```

## What I learned

- How to call an API with `requests` and read JSON
- How API keys work and how to keep them out of GitHub with `.env` and `.gitignore`
- What HTTP status codes like 401, 404 and 429 mean
- How rate limits work on free API plans

## Limitations

- Tested on only 5 sample indicators.
- The free VirusTotal key allows about 4 lookups per minute, so large lists are slow.
- The verdict rules are simple and can give false positives, as with google.com.
- IP addresses are checked with Python's `ipaddress` module, so invalid values like 999.1.1.1 are skipped as unknown. Only IPv4 is supported.
- Error handling for 401, 404 and 429 is in the code, but I only tested successful runs.

## Ideas to improve

- Let the thresholds be set in a config file
- Add more sources, such as URLScan or AlienVault OTX
- Validate IP addresses more strictly
