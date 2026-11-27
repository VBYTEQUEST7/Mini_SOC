"""IOC Extraction and Malicious Indicator Defanging Utilities for Safer SOC Reporting."""
import ipaddress
import re

IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
URL_RE = re.compile(r"\bhttps?://[^\s\"'<>]+", flags=re.IGNORECASE)
SHA256_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")
MD5_RE = re.compile(r"\b[a-fA-F0-9]{32}\b")
DOMAIN_RE = re.compile(
    r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+(?:com|net|org|io|ru|cn|xyz|top|info|biz|cc|me|gov|edu|vn)\b",
    flags=re.IGNORECASE,
)

BENIGN_DOMAINS = {
    "mozilla.org",
    "applewebkit.org",
    "sqlmap.org",
    "localhost",
    "microsoft.com",
    "google.com",
}


def is_private_or_loopback(ip_str: str) -> bool:
    """Return True if IP is strictly RFC1918 private or loopback (keep TEST-NETs as simulated external IPs!)."""
    if ip_str.startswith(("10.", "127.", "192.168.")):
        return True
    if ip_str.startswith("172."):
        parts = ip_str.split(".")
        if len(parts) == 4 and parts[1].isdigit() and 16 <= int(parts[1]) <= 31:
            return True
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        return ip_obj.is_loopback
    except ValueError:
        return False


def defang_ip(ip_str: str, skip_private: bool = True) -> str:
    """Convert external IP 185.190.140.22 -> 185.190.140[.]22 (keeps internal LAN IPs readable)."""
    if not ip_str or "." not in ip_str:
        return ip_str or ""
    if skip_private and is_private_or_loopback(ip_str):
        return ip_str
    idx = ip_str.rfind(".")
    return f"{ip_str[:idx]}[.]{ip_str[idx + 1:]}"


def defang_domain(domain: str) -> str:
    """Convert attacker-c2.org -> attacker-c2[.]org."""
    if not domain or "." not in domain:
        return domain or ""
    idx = domain.rfind(".")
    return f"{domain[:idx]}[.]{domain[idx + 1:]}"


def defang_url(url: str) -> str:
    """Convert http://evil.com/payload -> hxxp://evil[.]com/payload."""
    if not url:
        return ""
    out = re.sub(r"^https://", "hxxps://", url, flags=re.IGNORECASE)
    out = re.sub(r"^http://", "hxxp://", out, flags=re.IGNORECASE)
    # Defang host portion
    m = re.match(r"^(hxxps?://)([^/]+)(.*)$", out, flags=re.IGNORECASE)
    if m:
        scheme, host, rest = m.groups()
        return f"{scheme}{defang_domain(host)}{rest}"
    return out


def defang_ioc(value: str, ioc_type: str) -> str:
    t = (ioc_type or "").lower()
    if t == "ip":
        return defang_ip(value)
    if t == "url":
        return defang_url(value)
    if t == "domain":
        return defang_domain(value)
    return value


def defang_text(text: str, only_external_ips: bool = True) -> str:
    """Defang URLs, external IPs, and domains inside narrative/report prose."""
    if not text:
        return ""

    out = URL_RE.sub(lambda m: defang_url(m.group(0)), text)

    def _replace_ip(match: re.Match) -> str:
        ip_val = match.group(0)
        if only_external_ips and is_private_or_loopback(ip_val):
            return ip_val
        return defang_ip(ip_val)

    out = IPV4_RE.sub(_replace_ip, out)

    def _replace_domain(match: re.Match) -> str:
        dom = match.group(0)
        if dom.lower() in BENIGN_DOMAINS:
            return dom
        return defang_domain(dom)

    out = DOMAIN_RE.sub(_replace_domain, out)
    return out


def extract_iocs_from_text(*texts: str) -> list[dict]:
    """Extract unique IPs, URLs, Domains, and File Hashes from raw logs & alert context."""
    combined = "\n".join(t for t in texts if t)
    seen: set[tuple[str, str]] = set()
    iocs: list[dict] = []

    def _add(ioc_type: str, val: str, scope: str = "external"):
        key = (ioc_type, val.lower())
        if key in seen:
            return
        seen.add(key)
        iocs.append(
            {
                "type": ioc_type,
                "value": val,
                "defanged": defang_ioc(val, ioc_type),
                "scope": scope,
            }
        )

    for url in URL_RE.findall(combined):
        clean_url = url.rstrip(".,;)]}\"'")
        if "sqlmap.org" not in clean_url.lower():
            _add("url", clean_url)

    for ip_val in IPV4_RE.findall(combined):
        if ip_val == "127.0.0.1" or ip_val == "0.0.0.0":
            continue
        scope = "internal" if is_private_or_loopback(ip_val) else "external"
        _add("ip", ip_val, scope=scope)

    for dom in DOMAIN_RE.findall(combined):
        if dom.lower() not in BENIGN_DOMAINS:
            _add("domain", dom.lower())

    for sha in SHA256_RE.findall(combined):
        _add("sha256", sha.lower())

    for md5 in MD5_RE.findall(combined):
        # Avoid matching substrings of sha256 already captured
        if not any(md5.lower() in s["value"] for s in iocs if s["type"] == "sha256"):
            _add("md5", md5.lower())

    return iocs
