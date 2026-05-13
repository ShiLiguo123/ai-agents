#!/usr/bin/env python3
"""
IOC Extraction module — extracts accurate cybersecurity IOCs from article text.

Features:
- Handles defanged IOCs: hxxp://, [.], [::], hXXp, etc.
- Extracts from code blocks first (most reliable)
- Filters out non-IOC entities
- Returns structured IOC dict
"""

import re
import json
import iocextract
from urllib.parse import urlparse

# ── Load threat keyword scores ──────────────────────────────────────
_THREAT_KEYWORDS = []
try:
    with open("/home/shi/project/news-keyword-scores.json") as f:
        _THREAT_KEYWORDS = json.load(f)
except (FileNotFoundError, json.JSONDecodeError):
    _THREAT_KEYWORDS = []

# Compile keyword patterns (case-insensitive) for fast matching
_THREAT_PATTERNS = []
for entry in _THREAT_KEYWORDS:
    kw = entry.get("keyword", "")
    score = entry.get("score", 0)
    if kw:
        try:
            _THREAT_PATTERNS.append((re.compile(re.escape(kw), re.IGNORECASE), score))
        except re.error:
            pass

# ── Load whitelist domains (Cisco Top 1M) ──────────────────────────
_WHITELIST_DOMAINS = set()
try:
    with open("/home/shi/project/cisco_top_domain.txt") as f:
        for line in f:
            d = line.strip().lower()
            if d and not d.startswith("#"):
                _WHITELIST_DOMAINS.add(d)
except FileNotFoundError:
    pass

# ── Non-IOC exclusion list ──────────────────────────────────────────
# Domains that appear in articles but are almost never IOCs
_NON_IOC_DOMAINS = {
    # Social media
    "twitter.com", "x.com", "facebook.com", "linkedin.com", "youtube.com",
    "reddit.com", "instagram.com", "tiktok.com", "telegram.org", "whatsapp.com",
    "discord.com", "discord.gg", "weibo.com", "qq.com",
    # Article platforms
    "wikipedia.org", "medium.com", "github.com", "gitlab.com", "bitbucket.org",
    "stackoverflow.com", "stackexchange.com", "quora.com",
    # Major services
    "google.com", "gmail.com", "outlook.com", "yahoo.com", "microsoft.com",
    "apple.com", "amazon.com", "amazonaws.com", "azure.com", "azure.microsoft.com",
    "cloudflare.com", "akamai.com", "fastly.com", "cdn.", "jsdelivr.net",
    "googleapis.com", "gstatic.com", "google-analytics.com",
    # News / media
    "reuters.com", "ap.org", "bbc.com", "bbc.co.uk", "cnn.com", "nytimes.com",
    "bloomberg.com", "wsj.com", "theguardian.com",
    # Article's own domain (will be filtered dynamically)
}
# Keywords that indicate a URL is likely NOT an IOC
_NON_IOC_KEYWORDS = {
    "contact", "about", "privacy", "terms", "login", "signup", "register",
    "subscribe", "newsletter", "support", "help", "faq", "docs", "documentation",
    "pricing", "careers", "jobs", "shop", "store", "download", "cdn.",
    "static.", "assets.", "images.", "img.", "css.", "js.",
}
# Social/analytics domains that should always be excluded
_ALWAYS_EXCLUDE = {
    "doubleclick.net", "googlesyndication.com", "googleadservices.com",
    "facebook.net", "fbcdn.net", "twitter.com", "x.com", "linkedin.com",
    "youtube.com", "instagram.com", "reddit.com", "tiktok.com",
    "pinterest.com", "snapchat.com", "whatsapp.com", "telegram.org",
    "discord.com", "discord.gg",
}


def _is_whitelisted(domain: str) -> bool:
    """Check if a domain is in the Cisco Top 1M whitelist."""
    d = domain.lower().strip()
    if d in _WHITELIST_DOMAINS:
        return True
    # Also check subdomains against the whitelist
    parts = d.split(".")
    for i in range(1, len(parts) - 1):
        parent = ".".join(parts[i:])
        if parent in _WHITELIST_DOMAINS:
            return True
    return False


def _is_whitelisted_url(url: str) -> bool:
    """Check if a URL's domain is whitelisted."""
    try:
        domain = urlparse(url).netloc.lower()
        return _is_whitelisted(domain)
    except Exception:
        return False


def analyze_threat_content(text: str) -> dict:
    """
    Analyze article text for threat intelligence content.
    
    Returns:
        dict with:
        - threat_score: total sum of matched keyword scores
        - matched_keywords: list of {"keyword": str, "score": int} that matched
        - news_type: auto-classified article type
        - tags: list of Chinese threat tags derived from content
    """
    result = {
        "threat_score": 0,
        "matched_keywords": [],
        "news_type": "新闻",
        "tags": []
    }
    if not text:
        return result
    
    seen_keywords = set()
    total_score = 0
    matched = []
    
    for pattern, score in _THREAT_PATTERNS:
        m = pattern.search(text)
        if m:
            kw = m.group(0).strip()
            kw_lower = kw.lower()
            if kw_lower not in seen_keywords:
                seen_keywords.add(kw_lower)
                total_score += score
                matched.append({"keyword": kw, "score": score})
    
    result["threat_score"] = total_score
    result["matched_keywords"] = matched
    
    # Classify news type based on matched keywords and scores
    matched_text = " ".join(k["keyword"].lower() for k in matched)
    
    has_score_10 = any(k["score"] == 10 for k in matched)
    has_score_8 = any(k["score"] == 8 for k in matched)
    has_score_5 = any(k["score"] == 5 for k in matched)
    has_cve = bool(re.search(r'cve[-_]?\d{4}', matched_text, re.IGNORECASE))
    has_apt = bool(re.search(r'\bapt\b', matched_text, re.IGNORECASE))
    has_malware = bool(re.search(r'\b(malware|ransom|trojan|backdoor|worm|botnet|rat)\b', matched_text, re.IGNORECASE))
    has_vuln = bool(re.search(r'\b(vulnerabilit|exploit|0day|rce|poc)\b', matched_text, re.IGNORECASE))
    has_threat_report = bool(re.search(r'\b(threat\s*intel|threat\s*report|threat\s*analysis|security\s*report)\b', matched_text, re.IGNORECASE))
    
    if has_apt and total_score >= 10:
        result["news_type"] = "APT报告"
    elif has_score_10 and has_malware:
        result["news_type"] = "恶意软件分析报告"
    elif has_cve and has_vuln:
        result["news_type"] = "漏洞分析报告"
    elif has_threat_report or total_score >= 15:
        result["news_type"] = "威胁情报报告"
    elif has_vuln or has_cve:
        result["news_type"] = "漏洞分析报告"
    elif has_malware or has_score_8:
        result["news_type"] = "分析报告"
    elif has_score_5 or total_score >= 5:
        result["news_type"] = "安全新闻"
    else:
        result["news_type"] = "新闻"
    
    # ── Generate IOC threat tags ──
    tags = set()
    text_lower = text.lower()
    
    # Malware type tags
    malware_tags = [
        ("ransomware", "勒索软件"), ("ransom", "勒索软件"),
        ("trojan", "木马"), ("banking trojan", "银行木马"),
        ("rat", "远控木马"), ("remote access", "远控木马"),
        ("spyware", "间谍软件"), ("stealer", "窃密木马"), ("infostealer", "窃密木马"),
        ("loader", "加载器"), ("dropper", "释放器"),
        ("worm", "蠕虫"), ("botnet", "僵尸网络"),
        ("backdoor", "后门"), ("rootkit", "Rootkit"),
        ("keylogger", "键盘记录器"), ("clipper", "剪贴板劫持"),
        ("banker", "银行木马"),
        ("maldoc", "恶意文档"), ("macro", "宏病毒"),
        ("phishing", "钓鱼"), ("phish", "钓鱼"),
        ("spear phishing", "鱼叉钓鱼"), ("whaling", "鲸钓"),
        ("smishing", "短信钓鱼"), ("vishing", "语音钓鱼"),
        ("c2", "C2通信"), ("command and control", "C2通信"),
        ("c&c", "C2通信"),
        ("apt", "APT攻击"), ("apt group", "APT组织"),
        ("zero-day", "零日漏洞"), ("0day", "零日漏洞"),
        ("exploit", "漏洞利用"), ("rce", "远程代码执行"),
        ("ddos", "DDoS攻击"), ("dos", "拒绝服务"),
        ("malware", "恶意软件"), ("virus", "病毒"),
        ("wipers", "擦除器"), ("wiper", "擦除器"),
        ("crypto", "加密货币"), ("cryptojack", "挖矿木马"),
        ("miner", "挖矿木马"),
        ("bypass", "绕过技术"), ("evasion", "免杀绕过"),
        ("obfuscation", "代码混淆"), ("packer", "加壳保护"),
        ("credential", "凭证窃取"), ("password", "密码窃取"),
        ("supply chain", "供应链攻击"),
        ("watering hole", "水坑攻击"), ("drive-by", "路过式下载"),
        ("social engineering", "社会工程学"),
        ("injection", "注入攻击"), ("sqli", "SQL注入"),
        ("xss", "跨站脚本"), ("csrf", "跨站请求伪造"),
        ("proxy", "代理攻击"), ("vpn", "VPN滥用"),
        ("scam", "诈骗"), ("fraud", "欺诈"),
        ("darkweb", "暗网"), ("dark web", "暗网"),
        ("fake update", "虚假更新"), ("fakeapp", "虚假应用"),
        ("info stealer", "信息窃取"), ("information stealer", "信息窃取"),
        ("payload", "恶意载荷"), ("shellcode", "ShellCode"),
        ("mbr", "MBR破坏"), ("bootkit", "Bootkit"),
    ]
    for eng, cn in malware_tags:
        if eng in text_lower:
            tags.add(cn)
    
    # CVE-based tags
    cve_matches = re.findall(r'cve-\d{4}-\d{4,}', text_lower)
    if cve_matches:
        tags.add("漏洞利用")
        tags.add(f"CVE漏洞")
    
    # IP/network tags
    if re.search(r'\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b', text):
        if any(k["keyword"].lower() in ("c2", "c2 server", "c&c", "command and control") for k in matched):
            tags.add("C2服务器")
    
    # Hash tags
    if re.search(r'\b[a-f0-9]{32}\b', text_lower):
        tags.add("恶意哈希")
    
    # Domain/URL tags
    if has_score_10 or has_score_8:
        if re.search(r'hxxp|https?://', text_lower):
            tags.add("恶意链接")
    
    # Limit tags
    result["tags"] = sorted(list(tags))[:10]
    
    return result


def _refang(text: str) -> str:
    """Refang defanged indicators back to their real form."""
    # hxxp -> http, hXXp -> http
    text = re.sub(r'\bh[Xx][Xx][Pp]s?\b', lambda m: 'https' if m.group().endswith('s') else 'http', text)
    # [.] -> .
    text = text.replace('[.]', '.')
    text = text.replace('(.)', '.')
    text = text.replace('{.}', '.')
    # [:] -> :
    text = text.replace('[:]', ':')
    text = text.replace('(;)', ':')
    # [@] -> @
    text = text.replace('[@]', '@')
    text = text.replace('[at]', '@')
    # [://] -> ://
    text = text.replace('[://]', '://')
    # (dot) -> .
    text = re.sub(r'\bdot\b', '.', text, flags=re.IGNORECASE)
    # Remove spaces in IPs: 192 . 168 . 1 . 1 -> 192.168.1.1
    text = re.sub(r'(\d+)\s*\.\s*(\d+)\s*\.\s*(\d+)\s*\.\s*(\d+)', r'\1.\2.\3.\4', text)
    return text


def _extract_code_blocks(text: str) -> str:
    """Extract content from code blocks (both markdown and inline)."""
    code_content = []
    
    # Markdown code fences ```...```
    blocks = re.findall(r'```(?:.*?)\n(.*?)```', text, re.DOTALL)
    code_content.extend(blocks)
    
    # Inline code `...`
    inline = re.findall(r'`([^`]+)`', text)
    code_content.extend(inline)
    
    # Also extract content within <code> and <pre> tags (from HTML)
    code_blocks = re.findall(r'<(?:code|pre)[^>]*>(.*?)</(?:code|pre)>', text, re.DOTALL | re.IGNORECASE)
    code_content.extend(code_blocks)
    
    return '\n'.join(code_content)


def _parse_comma_separated_iocs(text: str) -> list:
    """Parse comma-separated IOC lists (common in security articles)."""
    results = []
    # Pattern: IP, IP, IP or hash, hash, hash
    lines = text.split('\n')
    for line in lines:
        # Check if line looks like a comma-separated list of IOCs
        parts = [p.strip() for p in line.split(',') if p.strip()]
        if len(parts) >= 3:
            ioc_count = 0
            for p in parts:
                # Check if it looks like an IOC
                if re.match(r'^(?:\d{1,3}\.){3}\d{1,3}$', p):  # IP
                    ioc_count += 1
                elif re.match(r'^[a-fA-F0-9]{32,}$', p):  # hash
                    ioc_count += 1
                elif re.match(r'^https?://', p):  # URL
                    ioc_count += 1
            if ioc_count >= len(parts) * 0.6:  # 60% are IOCs
                results.extend(parts)
    return results


def _is_likely_ioc_url(url: str, article_domain: str = "",
                       is_from_code_block: bool = False) -> bool:
    """Heuristic check if a URL is likely a real IOC vs non-IOC link."""
    try:
        parsed = urlparse(url)
        domain = parsed.netloc.lower()
        path = parsed.path.lower()
    except Exception:
        return False
    
    # Exclude article's own domain
    if article_domain and (domain == article_domain or domain.endswith('.' + article_domain)):
        return False
    
    # Check against Cisco Top 1M whitelist first
    if _is_whitelisted(domain):
        return False
    
    # Always exclude known non-IOC domains
    for excl in _ALWAYS_EXCLUDE:
        if excl in domain:
            return False
    for excl in _NON_IOC_DOMAINS:
        if domain == excl or domain.endswith('.' + excl):
            return False
    
    # IP-address based URLs are ALWAYS IOCs
    if re.match(r'^\d+\.\d+\.\d+\.\d+', domain):
        return True
    
    # URLs with suspicious paths are very likely IOCs
    suspicious_paths = ['/malware', '/exploit', '/payload', '/c2', '/bot', '/rat',
                        '/backdoor', '/shell', '/trojan', '/virus', '/worm',
                        '/phish', '/spam', '/ransom', '/steal', '/hack',
                        '/downloader', '/dropper', '/loader', '/inject',
                        '/keylogger', '/rootkit', '/credential', '/dump',
                        '/leak', '/breach', '/exploit', '/vuln', '/cve',
                        '/gate', '/panel', '/admin', '/shell', '/cmd',
                        '/login', '/wp-admin', '/webdav', '/upload',
                        '/payload', '/evil', '/malware', '/bad']
    for sp in suspicious_paths:
        if sp in path:
            return True
    
    # Random-looking subdomains are suspicious
    subdomain = domain.split('.')[0] if domain.count('.') >= 2 else ''
    if subdomain and len(subdomain) > 10 and re.match(r'^[a-z0-9]{10,}$', subdomain):
        return True
    
    # Suspicious TLDs for domains that aren't well-known
    suspicious_tlds = {'xyz', 'top', 'loan', 'work', 'download', 'gq', 'ml', 'cf', 'ga', 'tk',
                       'men', 'click', 'date', 'review', 'trade', 'webcam', 'science'}
    domain_tld = domain.split('.')[-1] if '.' in domain else ''
    if domain_tld in suspicious_tlds:
        return True
    
    # ── Now filter out likely non-IOC URLs ──
    
    # Paths that look like blog posts or news articles (NOT IOCs)
    non_ioc_paths = ['/blog', '/article', '/news', '/post', '/story', '/page',
                     '/category', '/tag', '/author', '/wp-content', '/about',
                     '/contact', '/privacy', '/terms', '/search', '/rss',
                     '/feed', '/atom', '/archive', '/2020', '/2021', '/2022',
                     '/2023', '/2024', '/2025', '/2026']
    for nip in non_ioc_paths:
        if nip in path:
            return False
    
    # Check path keywords
    for kw in _NON_IOC_KEYWORDS:
        if kw in path:
            return False
    
    # If it came from a code block, be more lenient
    if is_from_code_block:
        # Still filter out obviously non-IOC URLs
        if any(kw in path for kw in ['/blog', '/about', '/contact', '/privacy']):
            return False
        return True  # Code block URLs are more likely IOCs
    
    # For body-text URLs, be more strict
    # If URL contains common security vendor domains, it's likely a reference, not IOC
    vendor_domains = {
        'trendmicro', 'symantec', 'mcafee', 'kaspersky', 'fortinet', 'paloaltonetworks',
        'crowdstrike', 'mandiant', 'fireeye', 'secureworks', 'checkpoint', 'sophos',
        'cisa.gov', 'nist.gov', 'us-cert.gov', 'msrc.microsoft', 'microsoft.com',
        'cloudflare.com', 'akamai.com', 'fastly.com', 'imperva.com',
        'virustotal.com', 'abuseipdb.com', 'urlscan.io', 'any.run', 'hybrid-analysis.com',
        'alienvault.com', 'otx.alienvault.com', 'ibm.com', 'securitytxt.org',
    }
    for vd in vendor_domains:
        if domain == vd or domain.endswith('.' + vd):
            return False


def _is_public_ip(ip: str) -> bool:
    """Check if an IP is a public (internet-routable) IP."""
    try:
        parts = [int(p) for p in ip.split('.')]
        if len(parts) != 4:
            return False
        first = parts[0]
        # Private / reserved ranges
        if first == 0: return False                     # Current network
        if first == 10: return False                    # Private A
        if first == 127: return False                   # Loopback
        if first == 169 and parts[1] == 254: return False  # Link-local
        if first == 172 and 16 <= parts[1] <= 31: return False  # Private B
        if first == 192 and parts[1] == 168: return False  # Private C
        if first == 192 and parts[1] == 0 and parts[2] == 0: return False  # IANA
        if first == 198 and parts[1] == 18: return False  # Benchmarking
        if first >= 224: return False                   # Multicast + reserved
        # CGNAT (100.64.0.0/10)
        if first == 100 and 64 <= parts[1] <= 127: return False
        return True
    except (ValueError, IndexError):
        return False
    
    # Domains with common words are usually not IOCs
    common_domain_words = {'blog', 'news', 'www', 'mail', 'support', 'help', 'docs',
                          'api', 'app', 'www2', 'cdn', 'static', 'assets'}
    if domain.count('.') <= 2:  # Simple domains
        domain_name = domain.split('.')[0] if '.' in domain else domain
        if domain_name.lower() in common_domain_words:
            return False
    
    # Default: NOT an IOC from body text (be conservative)
    return False


def extract_iocs(text: str, html: str = "", article_url: str = "",
                 min_threat_score: int = 5) -> dict:
    """
    Extract cybersecurity IOCs from text.
    
    Uses threat keyword scoring to determine if the article contains
    actual threat intelligence before extracting IOCs.
    
    Args:
        text: Article body text (plain text)
        html: Raw HTML (optional, for code block extraction)
        article_url: The article's own URL (to exclude from IOC results)
        min_threat_score: Minimum threat score required (default: 5).
                          Articles below this threshold get empty IOCs.
                          Higher = more conservative, Lower = more aggressive.
    
    Returns:
        dict with keys: domain, ip, url, email, md5
        Each value is a list of unique, refanged IOC strings.
    """
    result = {"domain": [], "ip": [], "url": [], "email": [], "md5": []}
    
    if not text and not html:
        return {"domain": [], "ip": [], "url": [], "email": [], "md5": [],
                "threat_score": 0, "matched_keywords": [], "news_type": "新闻", "tags": []}
    
    # Analyze threat content
    threat_analysis = analyze_threat_content(text)
    threat_score = threat_analysis["threat_score"]
    
    # If article doesn't reach minimum threat score, return empty IOCs
    # but still include threat analysis
    if threat_score < min_threat_score:
        result = {"domain": [], "ip": [], "url": [], "email": [], "md5": []}
        result.update(threat_analysis)
        return result
    
    # Get article domain for exclusion
    article_domain = ""
    if article_url:
        try:
            article_domain = urlparse(article_url).netloc.lower()
        except Exception:
            pass
    
    # Combine sources
    combined = text
    
    # Extract from code blocks first (these are the most reliable IOC sources)
    code_text = ""
    if html:
        code_text += _extract_code_blocks(html)
    code_text += _extract_code_blocks(text)
    
    # Refang both
    refanged_code = _refang(code_text)
    refanged_body = _refang(combined)
    
    # ── Extract from code blocks (high confidence) ──
    
    # 1. IPs from code blocks
    ip_pattern = re.compile(
        r'(?<!\d)(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}'
        r'(?:25[0-5]|2[0-4]\d|[01]?\d\d?)(?!\d)'
    )
    code_ips = ip_pattern.findall(refanged_code)
    for ip in code_ips:
        if ip not in result["ip"] and _is_public_ip(ip):
            result["ip"].append(ip)
    
    # 2. Hashes from code blocks (MD5/SHA1/SHA256 - these are almost always IOCs)
    hash_pattern = re.compile(r'\b(?:[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64})\b')
    code_hashes = hash_pattern.findall(refanged_code)
    for h in code_hashes:
        h_lower = h.lower()
        if len(h_lower) == 32 and h_lower not in result["md5"]:
            result["md5"].append(h_lower)
    
    # 3. URLs from code blocks using iocextract
    code_urls = list(iocextract.extract_urls(refanged_code, refang=True))
    for url in code_urls:
        if _is_likely_ioc_url(url, article_domain, is_from_code_block=True) and url not in result["url"]:
            result["url"].append(url)
    
    # 4. Domains from code blocks
    for url in code_urls:
        try:
            domain = urlparse(url).netloc.lower()
            if domain and _is_likely_ioc_url(domain, article_domain):
                # Extract just the domain
                clean_domain = domain.split(':')[0]
                if clean_domain and clean_domain not in result["domain"]:
                    result["domain"].append(clean_domain)
        except Exception:
            pass
    
    # ── Extract explicitly labeled IOCs from body text ──
    # Security articles often label IOCs clearly: "IP: 1.2.3.4", "C2: host.com", etc.
    # These should always be extracted regardless of code block count.
    
    # Pattern for explicitly labeled IOCs in body text
    explicit_lines = []
    for line in refanged_body.split('\n'):
        line_stripped = line.strip()
        # Lines starting with IOC labels
        if re.match(
            r'^(?:\s*[-•*]\s*)?'
            r'(?:IP[:\s]|C2[:\s]|C&C[:\s]|URL[:\s]|Domain[:\s]|Host[:\s]|'
            r'MD5[:\s]|SHA[2561]?[:\s]|Hash[:\s]|Email[:\s]|邮件[：:]|'
            r'域名[：:]|地址[：:]|链接[：:]|下载[：:]|'
            r'Indicator[:\s]|IOC[:\s]|恶意[网址链接域名])',
            line_stripped, re.IGNORECASE
        ) and len(line_stripped) > 5:
            explicit_lines.append(line_stripped)
    
    if explicit_lines:
        explicit_text = '\n'.join(explicit_lines)
        explicit_refanged = _refang(explicit_text)
        
        # Extract from explicit lines
        exp_urls = list(iocextract.extract_urls(explicit_refanged, refang=True))
        exp_ips = ip_pattern.findall(explicit_refanged)
        exp_hashes = hash_pattern.findall(explicit_refanged)
        exp_emails = list(iocextract.extract_emails(explicit_refanged))
        
        for url in exp_urls:
            if url not in result["url"] and _is_likely_ioc_url(url, article_domain, is_from_code_block=True):
                result["url"].append(url)
        
        for ip in exp_ips:
            if ip not in result["ip"] and _is_public_ip(ip):
                result["ip"].append(ip)
        
        for h in exp_hashes:
            h_lower = h.lower()
            if len(h_lower) == 32 and h_lower not in result["md5"]:
                result["md5"].append(h_lower)
        
        for email in exp_emails:
            if email not in result["email"] and re.match(r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$', email):
                result["email"].append(email)
    
    # ── Now scan the body text for IOCs (lower confidence, more filtering) ──
    
    # Only extract more IOCs from body if we got few from code blocks
    got_few_from_code = (len(result["ip"]) + len(result["url"]) + len(result["md5"])) < 5
    
    if got_few_from_code:
        # Use iocextract on the refanged body
        body_urls = list(iocextract.extract_urls(refanged_body, refang=True))
        body_ips = list(iocextract.extract_ips(refanged_body))
        body_emails = list(iocextract.extract_emails(refanged_body))
        body_hashes = list(iocextract.extract_hashes(refanged_body))
        
        for url in body_urls:
            if url not in result["url"] and _is_likely_ioc_url(url, article_domain):
                result["url"].append(url)
        
        for ip in body_ips:
            if ip not in result["ip"] and _is_public_ip(ip):
                result["ip"].append(ip)
        
        for h in body_hashes:
            h_lower = h.lower()
            if len(h_lower) == 32 and h_lower not in result["md5"]:
                result["md5"].append(h_lower)
        
        for email in body_emails:
            if '@' in email and email not in result["email"]:
                # Filter valid emails
                if re.match(r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$', email):
                    result["email"].append(email)
    
    # ── Also add any code-block IPs/domains that appear in body text ──
    # (These are likely IOCs mentioned multiple times)
    
    # Deduplicate domain from URLs
    url_domains = set()
    for u in result["url"]:
        try:
            d = urlparse(u).netloc.lower()
            if d:
                url_domains.add(d)
        except Exception:
            pass
    
    result["domain"] = [d for d in result["domain"] if d not in url_domains]
    
    # Final deduplication
    result["domain"] = list(dict.fromkeys(result["domain"]))[:100]
    result["ip"] = list(dict.fromkeys(result["ip"]))[:100]
    result["url"] = list(dict.fromkeys(result["url"]))[:100]
    result["email"] = list(dict.fromkeys(result["email"]))[:20]
    result["md5"] = list(dict.fromkeys(result["md5"]))[:50]
    
    # Add threat analysis to result
    result.update(threat_analysis)
    
    return result


if __name__ == "__main__":
    # Test
    test = '''
    Indicators of Compromise:
    - C2: 185.220.101.42
    - Phishing: hxxp://evil-phishing[.]com/login
    - Hash: 44d88612fea8a8f36de82e1278abb02f
    - Email: attacker@malicious.net
    
    Reference: https://securityvendor.com/blog/threat-analysis
    Follow us on Twitter: https://twitter.com/securityvendor
    '''
    iocs = extract_iocs(test)
    import json
    print(json.dumps(iocs, indent=2))
