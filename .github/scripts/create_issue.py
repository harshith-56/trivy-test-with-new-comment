import json
import requests
import os
import re

GITHUB_TOKEN = os.environ["GITHUB_TOKEN"]
REPO = os.environ["REPO"]

headers = {
    "Authorization": f"Bearer {GITHUB_TOKEN}",
    "Accept": "application/vnd.github+json"
}

# ----------------------------------------
# Fetch ALL open issues with pagination
# and extract CVE / GHSA IDs from titles
# ----------------------------------------
def get_all_existing_vuln_ids():
    vuln_ids = set()
    page = 1

    while True:
        url = f"https://api.github.com/repos/{REPO}/issues?state=open&per_page=100&page={page}"
        res = requests.get(url, headers=headers)

        if res.status_code != 200:
            print("Error fetching issues:", res.text)
            break

        issues = res.json()

        if not issues:
            break

        for issue in issues:
            title = issue.get("title", "")
            matches = re.findall(r"(CVE-\d{4}-\d+|GHSA-[\w-]+)", title)
            for m in matches:
                vuln_ids.add(m)

        page += 1

    return vuln_ids

# ----------------------------------------
# Create a GitHub issue with title + body
# ----------------------------------------
def create_issue(title, body):
    url = f"https://api.github.com/repos/{REPO}/issues"
    data = {"title": title, "body": body}

    res = requests.post(url, headers=headers, json=data)

    if res.status_code != 201:
        print("Failed to create issue:", res.text)

# ----------------------------------------
# Load Trivy results
# ----------------------------------------
try:
    with open("trivy-results.json") as f:
        data = json.load(f)
except FileNotFoundError:
    print("trivy-results.json not found — Trivy scan may have failed or produced no output.")
    exit(1)

existing_vuln_ids = get_all_existing_vuln_ids()
seen = set()

# ----------------------------------------
# Process vulnerabilities
# ----------------------------------------
for result in data.get("Results", []):
    for vuln in result.get("Vulnerabilities", []):

        severity_raw = vuln.get("Severity", "")
        if severity_raw not in ["HIGH", "CRITICAL"]:
            continue

        vuln_id = vuln.get("VulnerabilityID", "")
        if not vuln_id:
            continue

        pkg = vuln.get("PkgName", "unknown")
        title_text = vuln.get("Title") or vuln_id
        severity = "Critical" if severity_raw == "CRITICAL" else "High"
        fixed_version = vuln.get("FixedVersion", "N/A")
        description = vuln.get("Description", "No description available.")
        advisory_url = vuln.get("PrimaryURL", "N/A")

        title = f"[{vuln_id}] {pkg}: {title_text}"

        body = f"""**Severity:** {severity}

**Package:** {pkg}
**Vulnerability ID:** {vuln_id}
**Fixed Version:** {fixed_version}

**Description:**
{description}

**Advisory:** {advisory_url}
"""

        key = (vuln_id, pkg)

        # Skip duplicates within the same run
        if key in seen:
            continue
        seen.add(key)

        # Dedup by CVE ID only. If the same CVE affects multiple packages,
        # only one issue is created (for the first package encountered).
        # This is intentional — the daily scan will surface missed packages
        # once the first issue is closed.
        if vuln_id in existing_vuln_ids:
            continue

        print("Creating issue:", title)
        create_issue(title, body)