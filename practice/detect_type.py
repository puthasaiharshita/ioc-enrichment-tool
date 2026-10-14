import re

# Patterns for each indicator type
IP_PATTERN = re.compile(r"^(\d{1,3}\.){3}\d{1,3}$")
MD5_PATTERN = re.compile(r"^[a-fA-F0-9]{32}$")
SHA1_PATTERN = re.compile(r"^[a-fA-F0-9]{40}$")
SHA256_PATTERN = re.compile(r"^[a-fA-F0-9]{64}$")
DOMAIN_PATTERN = re.compile(r"^([a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}$")


def detect_type(ioc):
    """Return the type of an indicator as a string."""
    if IP_PATTERN.match(ioc):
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


with open("iocs.txt") as file:
    for line in file:
        ioc = line.strip()
        if ioc:
            print(ioc, "->", detect_type(ioc))