#!/usr/bin/env python3
"""
Crawl + IOC extraction tool.
Independent version — no Hermes/MCP dependency.
"""
import asyncio, json, os, sys, hashlib, copy
from datetime import datetime
from urllib.parse import urlparse

# Add IOC extractor to path
_TOOLS_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, _TOOLS_DIR)
from extract_iocs import extract_iocs


async def crawl_url(url: str, timeout: int = 30) -> dict:
    """Crawl a URL and return structured JSON with IOC extraction."""
    import httpx
    from bs4 import BeautifulSoup
    
    async with httpx.AsyncClient(
        follow_redirects=True, timeout=timeout,
        headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"}
    ) as client:
        resp = await client.get(url)
        resp.raise_for_status()
        html = resp.text
        soup = BeautifulSoup(html, "html.parser")
        parsed = urlparse(url)
        host = parsed.netloc.lower().lstrip("www.")
        
        # Title
        title = ""
        if soup.title and soup.title.string:
            title = soup.title.string.strip()
        for meta in soup.find_all("meta"):
            n = meta.get("property", "") or meta.get("name", "")
            if n in ("og:title", "twitter:title") and meta.get("content"):
                title = meta["content"]; break
        
        # Publication time
        pub_time = ""
        for attr in ["article:published_time", "date", "pubdate", "dc.date", "datePublished"]:
            m = soup.find("meta", attrs={"property": attr}) or soup.find("meta", attrs={"name": attr})
            if m and m.get("content"):
                pub_time = m["content"][:25]; break
        if not pub_time:
            t = soup.find("time")
            if t and t.get("datetime"):
                pub_time = t["datetime"][:25]
        if not pub_time:
            for script in soup.find_all("script", type="application/ld+json"):
                try:
                    c = script.string or script.get_text()
                    if not c: continue
                    ld = json.loads(c)
                    if isinstance(ld, list): ld = ld[0]
                    for k in ["datePublished", "dateCreated", "dateModified", "uploadDate"]:
                        if k in ld: pub_time = ld[k][:25]; break
                    if pub_time: break
                except: pass
        
        # Body text
        body_text = ""
        article = soup.find("article") or soup.find("main")
        if article:
            body_text = article.get_text(separator="\n", strip=True)[:80000]
        else:
            body = copy.copy(soup.body) if soup.body else soup
            if body:
                for tag in body(["script", "style", "nav", "footer", "header", "aside"]):
                    tag.decompose()
                body_text = body.get_text(separator="\n", strip=True)[:80000]
        
        # IOC extraction
        ioc_r = extract_iocs(body_text, html, url)
        
        result = {
            "host": host,
            "title": title,
            "time": pub_time,
            "org_url": url,
            "body_text": body_text,
            "threat_score": ioc_r.get("threat_score", 0),
            "matched_keywords": ioc_r.get("matched_keywords", []),
            "news_type": ioc_r.get("news_type", "新闻"),
            "tags": ioc_r.get("tags", []),
            "ioc": {k: ioc_r[k] for k in ["domain", "ip", "url", "email", "md5"] if k in ioc_r}
        }
        return result


def save_result(data: dict, output_dir: str) -> str:
    """Save structured result as JSON file. Returns filepath."""
    os.makedirs(output_dir, exist_ok=True)
    url = data.get("org_url", "")
    fname = f"{data['host']}_{hashlib.md5(url.encode()).hexdigest()[:8]}.json"
    fp = os.path.join(output_dir, fname)
    with open(fp, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
    return fp


def format_result(data: dict, verbose: bool = False) -> str:
    """Format result for display."""
    lines = [f"✅ {data['title'][:80]}"]
    ioc = data["ioc"]
    ioc_total = sum(len(v) for v in ioc.values())
    lines.append(f"   host={data['host']} score={data['threat_score']} type={data['news_type']}")
    lines.append(f"   tags={data['tags']}")
    lines.append(f"   IOC: {ioc_total}个 (domain={len(ioc['domain'])} ip={len(ioc['ip'])} url={len(ioc['url'])} email={len(ioc['email'])} md5={len(ioc['md5'])})")
    if verbose:
        lines.append(f"   time={data['time']}")
        lines.append(f"   body={len(data['body_text'])} chars")
    return "\n".join(lines)


async def crawl_urls(urls: list[str], output_dir: str, timeout: int = 30, concurrency: int = 3) -> list[dict]:
    """Crawl multiple URLs with concurrency control."""
    sem = asyncio.Semaphore(concurrency)
    
    async def crawl_one(url: str) -> dict:
        async with sem:
            try:
                data = await crawl_url(url, timeout)
                fp = save_result(data, output_dir)
                print(f"  ✅ {data['host']} - {data['title'][:50]}")
                return data
            except Exception as e:
                print(f"  ❌ {url[:60]} - {str(e)[:40]}")
                return {"host": "", "title": "", "org_url": url, "error": str(e)}
    
    tasks = [crawl_one(url) for url in urls]
    return await asyncio.gather(*tasks)
