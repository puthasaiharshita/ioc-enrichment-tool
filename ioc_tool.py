import csv
import ipaddress
import os
import re
import time
import requests
from dotenv import load_dotenv

# Read the keys from .env
load_dotenv()
VT_KEY = os.getenv("VT_API_KEY")
ABUSE_KEY = os.getenv("ABUSEIPDB_API_KEY")

if not VT_KEY or not ABUSE_KEY:
    print("A key is missing. Check your .env file.")
    raise SystemExit

# Patterns for each indicator type
MD5_PATTERN = re.compile(r"^[a-fA-F0-9]{32}$")
SHA1_PATTERN = re.compile(r"^[a-fA-F0-9]{40}$")
SHA256_PATTERN = re.compile(r"^[a-fA-F0-9]{64}$")
DOMAIN_PATTERN = re.compile(r"^([a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}$")

def is_ipv4(value):
    """True only for a real IPv4 address, so 999.1.1.1 is rejected."""
    try:
        ipaddress.IPv4Address(value)
        return True
    except ValueError:
        return False
        
def detect_type(ioc):
    """Return the type of an indicator as a string."""
    if is_ipv4(ioc):
        return "ip"
    if MD5_PATTERN.match(ioc):
        return "md5"
    if SHA1_PATTERN.match(ioc):
        return "sha1"
    if SHA256_PATTERN.match(ioc):
        return "sha256"
    if DOMAIN_PATTERN.match(ioc):
        return "domain"
    return "unknown"


def vt_url(ioc, ioc_type):
    """Pick the right VirusTotal address for this type."""
    base = "https://www.virustotal.com/api/v3/"
    if ioc_type == "ip":
        return base + "ip_addresses/" + ioc
    if ioc_type == "domain":
        return base + "domains/" + ioc
    return base + "files/" + ioc


def check_virustotal(ioc, ioc_type):
    """Ask VirusTotal. Returns a stats dictionary, or None if no data."""
    headers = {"x-apikey": VT_KEY}
    try:
        response = requests.get(vt_url(ioc, ioc_type), headers=headers, timeout=10)
    except requests.exceptions.RequestException as error:
        print("  VirusTotal request failed:", error)
        return None

    if response.status_code == 404:
        print("  VirusTotal: no record of this item (404).")
        return None
    if response.status_code == 401:
        print("  VirusTotal 401: key is wrong or missing.")
        return None
    if response.status_code == 429:
        print("  VirusTotal 429: rate limit hit.")
        return None
    if response.status_code != 200:
        print("  VirusTotal unexpected status:", response.status_code)
        return None

    attributes = response.json()["data"]["attributes"]
    return attributes.get("last_analysis_stats", {})


def check_abuseipdb(ip):
    """Ask AbuseIPDB (IPs only). Returns the data dictionary, or None."""
    url = "https://api.abuseipdb.com/api/v2/check"
    headers = {"Key": ABUSE_KEY, "Accept": "application/json"}
    params = {"ipAddress": ip, "maxAgeInDays": 90}
    try:
        response = requests.get(url, headers=headers, params=params, timeout=10)
    except requests.exceptions.RequestException as error:
        print("  AbuseIPDB request failed:", error)
        return None

    if response.status_code == 429:
        print("  AbuseIPDB 429: daily limit hit.")
        return None
    if response.status_code != 200:
        print("  AbuseIPDB unexpected status:", response.status_code)
        return None

    return response.json()["data"]


def decide_verdict(vt_stats, abuse_data):
    """Turn the numbers into MALICIOUS / SUSPICIOUS / CLEAN / UNKNOWN."""
    if vt_stats is None and abuse_data is None:
        return "UNKNOWN"

    vt_malicious = 0
    vt_suspicious = 0
    if vt_stats:
        vt_malicious = vt_stats.get("malicious", 0)
        vt_suspicious = vt_stats.get("suspicious", 0)

    abuse_score = 0
    if abuse_data:
        abuse_score = abuse_data.get("abuseConfidenceScore", 0)

    if vt_malicious >= 5 or abuse_score >= 75:
        return "MALICIOUS"
    if vt_malicious >= 1 or vt_suspicious >= 1 or abuse_score >= 25:
        return "SUSPICIOUS"
    return "CLEAN"


# Read the list of indicators
with open("iocs.txt") as file:
    lines = [line.strip() for line in file if line.strip()]

results = []

for position, ioc in enumerate(lines):
    ioc_type = detect_type(ioc)
    print("Checking", ioc, "(" + ioc_type + ")")

    vt_stats = None
    abuse_data = None

    if ioc_type == "unknown":
        print("  Skipped: could not tell what type this is.")
    else:
        vt_stats = check_virustotal(ioc, ioc_type)
        if ioc_type == "ip":
            abuse_data = check_abuseipdb(ioc)

    verdict = decide_verdict(vt_stats, abuse_data)
    print("  Verdict:", verdict)

    results.append({
        "ioc": ioc,
        "type": ioc_type,
        "vt_malicious": vt_stats.get("malicious") if vt_stats else "",
        "vt_suspicious": vt_stats.get("suspicious") if vt_stats else "",
        "vt_harmless": vt_stats.get("harmless") if vt_stats else "",
        "abuse_score": abuse_data.get("abuseConfidenceScore") if abuse_data else "",
        "abuse_reports": abuse_data.get("totalReports") if abuse_data else "",
        "verdict": verdict,
    })

    # Free VirusTotal key = about 4 lookups per minute
    if position < len(lines) - 1:
        print("  (waiting 16 seconds for the rate limit, please don't press anything...)")
        time.sleep(16)

# Write the CSV file
columns = ["ioc", "type", "vt_malicious", "vt_suspicious", "vt_harmless",
           "abuse_score", "abuse_reports", "verdict"]

with open("results.csv", "w", newline="", encoding="utf-8") as csv_file:
    writer = csv.DictWriter(csv_file, fieldnames=columns)
    writer.writeheader()
    writer.writerows(results)

print("Done. Saved", len(results), "results to results.csv")
