import os
import requests
from dotenv import load_dotenv

# Read the keys from the .env file
load_dotenv()
VT_KEY = os.getenv("VT_API_KEY")
ABUSE_KEY = os.getenv("ABUSEIPDB_API_KEY")

# The IP we want to check (8.8.8.8 is Google DNS, a safe known IP)
ip = "8.8.8.8"

# Stop early if the keys were not loaded
if not VT_KEY or not ABUSE_KEY:
    print("A key is missing. Check that .env exists and both names are spelled correctly.")
    raise SystemExit


def explain_status(code):
    """Turn a status code into a plain-English message."""
    messages = {
        401: "401 Unauthorized: the key is missing or wrong. Check your .env file.",
        403: "403 Forbidden: this key is not allowed to do that.",
        404: "404 Not Found: the service has no record of this item.",
        429: "429 Too Many Requests: rate limit hit. Wait a bit and try again.",
    }
    return messages.get(code, "Unexpected status code: " + str(code))


def check_virustotal(ip):
    url = "https://www.virustotal.com/api/v3/ip_addresses/" + ip
    headers = headers = {"x-apikey": VT_KEY}
    try:
        response = requests.get(url, headers=headers, timeout=10)
    except requests.exceptions.RequestException as error:
        print("VirusTotal request failed:", error)
        return
    if response.status_code != 200:
        print("VirusTotal:", explain_status(response.status_code))
        return
    attributes = response.json()["data"]["attributes"]
    stats = attributes.get("last_analysis_stats", {})
    print("--- VirusTotal ---")
    print("Malicious engines:", stats.get("malicious"))
    print("Suspicious engines:", stats.get("suspicious"))
    print("Harmless engines:", stats.get("harmless"))
    print("Owner:", attributes.get("as_owner"))
    print("Country:", attributes.get("country"))


def check_abuseipdb(ip):
    url = "https://api.abuseipdb.com/api/v2/check"
    headers = {"Key": ABUSE_KEY, "Accept": "application/json"}
    params = {"ipAddress": ip, "maxAgeInDays": 90}
    try:
        response = requests.get(url, headers=headers, params=params, timeout=10)
    except requests.exceptions.RequestException as error:
        print("AbuseIPDB request failed:", error)
        return
    if response.status_code != 200:
        print("AbuseIPDB:", explain_status(response.status_code))
        return
    data = response.json()["data"]
    print("--- AbuseIPDB ---")
    print("Abuse confidence score (0-100):", data.get("abuseConfidenceScore"))
    print("Total reports (last 90 days):", data.get("totalReports"))
    print("ISP:", data.get("isp"))
    print("Country:", data.get("countryCode"))


print("Checking IP:", ip)
check_virustotal(ip)
check_abuseipdb(ip)