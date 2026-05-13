#!/usr/bin/env python3
"""
Crawl4AI MCP Server — wraps crawl4ai's web crawling/scraping as MCP tools.
Falls back to lightweight HTTP scraping (httpx + BeautifulSoup) when Playwright
browser is not available.

Supports structured JSON output with IOC extraction for cybersecurity articles.

Usage:
    python crawl4ai_mcp_server.py             # stdio mode (default, for Hermes Agent)
    python crawl4ai_mcp_server.py --sse       # SSE mode (HTTP server)
"""

import asyncio
import sys
import os
import json
import argparse
import hashlib
import re
import copy
from datetime import datetime
from typing import Optional
from urllib.parse import urljoin, urlparse

# Import improved IOC extraction
sys.path.insert(0, os.path.expanduser("~/.hermes/skills/security/ioc-extraction/scripts"))
from extract_iocs import extract_iocs as _extract_iocs_smart, _refang

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("Crawl4AI", instructions="Web crawling & scraping using Crawl4AI")

# ── Browser availability check ──────────────────────────────────────
_HAS_PLAYWRIGHT = os.path.exists(
    os.path.expanduser("~/.cache/ms-playwright/chromium-1217/chrome-linux64/chrome")
)

# ── IOC extraction patterns ─────────────────────────────────────────
_IP_PATTERN = re.compile(
    r'(?<![.\d])(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)(?![.\d])'
)
_URL_PATTERN = re.compile(r'https?://[^\s<>"\'\]\)]+(?:\.[^\s<>"\'\]\)]+)+[^\s<>"\'\]\)]*')
_EMAIL_PATTERN = re.compile(r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}')
_MD5_PATTERN = re.compile(r'\b[a-fA-F0-9]{32}\b')
_DOMAIN_PATTERN = re.compile(
    r'(?<![@\w.])(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+'
    r'(?:com|org|net|gov|edu|io|co|cn|uk|ru|de|jp|fr|au|ca|kr|br|in|it|nl|es|'
    r'mil|int|eu|info|biz|tv|me|cc|top|xyz|online|site|tech|store|blog|'
    r'app|dev|ai|pro|name|mobi|edu|asn|id|vn|th|sg|hk|tw|nz|za|mx|ar|pl|se|be|ch|at|dk|fi|no|pt|gr|cz|sk|hu|ro|bg|rs|hr|si|lt|lv|ee|is|lu|mt)'
    r'(?![\w.])'
)
# Exclude common false positives
_SKIP_DOMAINS = {'example.com', 'localhost', 'google.com', 'facebook.com', 'twitter.com', 'youtube.com',
                 'linkedin.com', 'github.com', 'gmail.com', 'outlook.com', 'yahoo.com', 'wikipedia.org',
                 'amazon.com', 'reddit.com', 'whatsapp.com', 'telegram.org', 'weibo.com', 'qq.com',
                 'baidu.com', '163.com', '126.com', 'sina.com', 'sohu.com', 'bing.com', 'msn.com'}


def _extract_ioc(text: str, html: str = "", url: str = "") -> dict:
    """Extract cybersecurity IOC indicators using smart IOC extraction.
    
    Returns dict with keys: domain, ip, url, email, md5, threat_score, matched_keywords, news_type
    """
    body_text = text or ""
    return _extract_iocs_smart(body_text, html or "", url)


def _extract_time(soup, html: str = "") -> str:
    """Extract publication time from HTML metadata."""
    # Try common meta tags
    for attr_name in ["article:published_time", "date", "pubdate", "dc.date",
                      "datePublished", "date_modified", "og:updated_time"]:
        meta = soup.find("meta", attrs={"property": attr_name}) or \
               soup.find("meta", attrs={"name": attr_name})
        if meta and meta.get("content"):
            return meta["content"].strip()[:25]

    # Try <time> tag
    time_tag = soup.find("time")
    if time_tag and time_tag.get("datetime"):
        return time_tag["datetime"].strip()[:25]

    # Try common class names
    for cls in ["entry-date", "post-date", "article-date", "published", "date"]:
        el = soup.find(class_=cls) or soup.find(id=cls)
        if el:
            txt = el.get_text(strip=True)[:50]
            if txt:
                return txt

    # Try JSON-LD
    for script in soup.find_all("script", type="application/ld+json"):
        try:
            data = json.loads(script.string)
            if isinstance(data, list):
                data = data[0]
            for key in ["datePublished", "dateCreated", "dateModified", "uploadDate"]:
                if key in data:
                    return data[key][:25]
        except Exception:
            pass

    return ""


def _extract_body_text(soup) -> str:
    """Extract the main article body text."""
    # Try article tag
    article = soup.find("article")
    if article:
        return article.get_text(separator="\n", strip=True)[:100000]

    # Try main tag
    main = soup.find("main")
    if main:
        return main.get_text(separator="\n", strip=True)[:100000]

    # Try common content classes
    for cls in ["content", "post-content", "entry-content", "article-content",
                "post-body", "article-body", "story-body", "c-entry-content",
                "post-text", "blog-post", "article__content", "entry__content"]:
        el = soup.find(class_=cls)
        if el:
            return el.get_text(separator="\n", strip=True)[:100000]

    # Try div with role="main" or id="content"
    main_div = soup.find("div", role="main") or soup.find(id="content")
    if main_div:
        return main_div.get_text(separator="\n", strip=True)[:100000]

    # Fallback: body without nav/footer/header
    body = copy.copy(soup.body) if soup.body else soup
    if body:
        for tag in body(["script", "style", "nav", "footer", "header", "aside"]):
            tag.decompose()
        return body.get_text(separator="\n", strip=True)[:100000]

    return ""


def _make_structured_result(url: str, html: str, title: str, metadata: dict, raw_content: str) -> dict:
    """Build the structured JSON result from crawled data."""
    from bs4 import BeautifulSoup
    soup = BeautifulSoup(html, 'html.parser')

    parsed = urlparse(url)
    host = parsed.netloc.lower().lstrip("www.")

    # Title
    if not title and metadata.get("title"):
        title = metadata["title"]
    if not title and soup.title and soup.title.string:
        title = soup.title.string.strip()

    # Time
    pub_time = _extract_time(soup, html)
    if not pub_time and metadata.get("article:published_time"):
        pub_time = metadata["article:published_time"]
    if not pub_time:
        pub_time = ""

    # Body text
    body_text = _extract_body_text(soup)

    # Use raw_content for IOC extraction (more complete)
    combined_for_ioc = body_text + "\n" + raw_content

    # IOC extraction
    full_ioc = _extract_ioc(combined_for_ioc, html, url)
    
    # Separate IOC indicators from threat analysis fields
    ioc = {k: full_ioc[k] for k in ["domain", "ip", "url", "email", "md5"] if k in full_ioc}
    threat_score = full_ioc.get("threat_score", 0)
    matched_keywords = full_ioc.get("matched_keywords", [])
    news_type = full_ioc.get("news_type", "新闻")
    tags = full_ioc.get("tags", [])

    # Build result
    result = {
        "host": host,
        "title": title,
        "time": pub_time,
        "org_url": url,
        "body_text": body_text,
        "threat_score": threat_score,
        "matched_keywords": matched_keywords,
        "news_type": news_type,
        "tags": tags,
        "ioc": ioc
    }

    return result


# ── Helpers ──────────────────────────────────────────────────────────
def _html_to_markdown(html: str, url: str = "") -> str:
    """Convert HTML to clean markdown using BeautifulSoup."""
    try:
        from bs4 import BeautifulSoup
        import html2text
        h = html2text.HTML2Text()
        h.body_width = 0
        h.ignore_links = False
        h.ignore_images = False
        h.ignore_emphasis = False
        h.ignore_tables = False
        h.skip_internal_links = True
        h.protect_links = True
        h.mark_code = True
        md = h.handle(html)
        md = re.sub(r'\n{4,}', '\n\n\n', md)
        return md.strip()
    except ImportError:
        try:
            from bs4 import BeautifulSoup
            soup = BeautifulSoup(html, 'html.parser')
            for tag in soup(['script', 'style', 'nav', 'footer', 'header']):
                tag.decompose()
            text = soup.get_text(separator='\n', strip=True)
            return text[:50000]
        except ImportError:
            return f"HTML content ({len(html)} bytes, requires beautifulsoup4 for markdown conversion)"


async def _crawl_with_httpx(url: str) -> dict:
    """Lightweight HTTP crawling without a browser."""
    try:
        import httpx
        async with httpx.AsyncClient(
            follow_redirects=True,
            timeout=30.0,
            headers={
                "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                              "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
            }
        ) as client:
            resp = await client.get(url)
            resp.raise_for_status()
            html = resp.text

            from bs4 import BeautifulSoup
            soup = BeautifulSoup(html, 'html.parser')

            title = ""
            if soup.title and soup.title.string:
                title = soup.title.string.strip()

            metadata = {"url": str(resp.url), "status": resp.status_code, "title": title}
            for meta in soup.find_all("meta"):
                name = meta.get("name") or meta.get("property") or ""
                content = meta.get("content", "")
                if name and content:
                    metadata[name] = content[:200]

            internal_links = []
            external_links = []
            for a in soup.find_all("a", href=True):
                href = a["href"]
                full_url = urljoin(str(resp.url), href)
                if full_url.startswith(("http://", "https://")):
                    if urlparse(full_url).netloc == urlparse(str(resp.url)).netloc:
                        internal_links.append({"href": full_url, "text": a.get_text(strip=True)[:100]})
                    else:
                        external_links.append({"href": full_url, "text": a.get_text(strip=True)[:100]})

            markdown = _html_to_markdown(html, str(resp.url))

            return {
                "success": True,
                "markdown": markdown[:50000],
                "metadata": metadata,
                "links": {"internal": internal_links, "external": external_links},
                "html": html,
                "error_message": None,
            }
    except ImportError as e:
        missing = str(e).split()[-1].strip("'") if "'" in str(e) else "httpx/beautifulsoup4"
        return {
            "success": False,
            "error_message": f"Missing dependency: {missing}. Install with: pip install {missing.lower()}",
            "markdown": None, "metadata": {}, "links": {}, "html": None,
        }
    except Exception as e:
        return {
            "success": False,
            "error_message": str(e),
            "markdown": None, "metadata": {}, "links": {}, "html": None,
        }


async def _crawl_with_crawl4ai(url: str, **kwargs) -> dict:
    """Crawl using crawl4ai with Playwright browser."""
    from crawl4ai import AsyncWebCrawler
    from crawl4ai.async_configs import CrawlerRunConfig

    config = CrawlerRunConfig(verbose=False, **kwargs)

    try:
        async with AsyncWebCrawler() as crawler:
            result = await crawler.arun(url=url, config=config)
            if result.success:
                return {
                    "success": True,
                    "markdown": (result.markdown or "")[:50000],
                    "metadata": result.metadata or {},
                    "links": result.links or {},
                    "html": getattr(result, 'html', ''),
                    "error_message": None,
                }
            else:
                return {
                    "success": False,
                    "error_message": result.error_message,
                    "markdown": None, "metadata": {}, "links": {}, "html": None,
                }
    except Exception as e:
        return {"success": False, "error_message": str(e),
                "markdown": None, "metadata": {}, "links": {}, "html": None}


async def _crawl(url: str, **kwargs) -> dict:
    """Try crawl4ai first, fall back to HTTP-based crawling."""
    use_playwright = kwargs.pop("use_playwright", _HAS_PLAYWRIGHT)
    if use_playwright and _HAS_PLAYWRIGHT:
        result = await _crawl_with_crawl4ai(url, **kwargs)
        if result["success"]:
            return result
    return await _crawl_with_httpx(url)


# ── Tools ───────────────────────────────────────────────────────────

@mcp.tool(
    name="crawl_url",
    description="Crawl a single URL and extract its content as Markdown. Returns clean, LLM-friendly markdown."
)
async def crawl_url(
    url: str,
    word_count_threshold: int = 10,
    extraction_strategy: str = "basic",
    query: Optional[str] = None
) -> str:
    """
    Crawl a single URL and extract its content.

    Args:
        url: The URL to crawl
        word_count_threshold: Minimum word count for content blocks (default: 10)
        extraction_strategy: 'basic' for standard extraction, 'llm' for LLM-based extraction (requires OPENAI_API_KEY)
        query: Optional query for LLM-based extraction to focus on specific information
    """
    result = await _crawl(url)
    if not result["success"]:
        return f"Failed to crawl URL: {result['error_message']}"

    output = []
    if result.get("metadata", {}).get("title"):
        output.append(f"# {result['metadata']['title']}\n")

    md = result.get("markdown", "")
    if md:
        output.append(md[:40000])
    else:
        output.append("(No content extracted)")

    meta = result.get("metadata", {})
    if meta:
        output.append("\n---\n### Metadata")
        for k, v in meta.items():
            if k not in ("url", "status") and v:
                output.append(f"- **{k}**: {str(v)[:200]}")

    links = result.get("links", {})
    if links:
        internal = links.get("internal", [])
        external = links.get("external", [])
        output.append(f"\n### Links: {len(internal)} internal, {len(external)} external")

    return "\n".join(output)


@mcp.tool(
    name="crawl_url_json",
    description=(
        "Crawl a URL and return structured JSON with fields: "
        "host, title, time, org_url, body_text, ioc{domain,ip,url,email,md5}. "
        "Best for cybersecurity article crawling with IOC extraction."
    )
)
async def crawl_url_json(
    url: str,
    word_count_threshold: int = 10
) -> str:
    """
    Crawl a URL and return structured JSON for cybersecurity intelligence.

    Output structure:
    {
      "host": "example.com",
      "title": "Article Title",
      "time": "2026-05-12 10:22:00",
      "org_url": "https://example.com/article/1",
      "body_text": "...",
      "ioc": {
        "domain": [],
        "ip": [],
        "url": [],
        "email": [],
        "md5": []
      }
    }

    Args:
        url: The URL to crawl
        word_count_threshold: Minimum word count for content blocks (default: 10)
    """
    # Crawl
    raw_result = await _crawl(url)
    if not raw_result["success"]:
        return json.dumps({
            "host": urlparse(url).netloc.lower().lstrip("www."),
            "title": "",
            "time": "",
            "org_url": url,
            "body_text": "",
            "threat_score": 0,
            "matched_keywords": [],
            "news_type": "新闻",
            "tags": [],
            "ioc": {"domain": [], "ip": [], "url": [], "email": [], "md5": []},
            "error": raw_result["error_message"]
        }, ensure_ascii=False, indent=2)

    html = raw_result.get("html", "")
    markdown = raw_result.get("markdown", "")
    metadata = raw_result.get("metadata", {})
    title = metadata.get("title", "")

    # Build structured result
    from bs4 import BeautifulSoup
    soup = BeautifulSoup(html, 'html.parser') if html else None

    parsed = urlparse(url)
    host = parsed.netloc.lower().lstrip("www.")

    # Title
    if not title and soup and soup.title and soup.title.string:
        title = soup.title.string.strip()

    # Publication time
    pub_time = ""
    if soup:
        pub_time = _extract_time(soup, html)
    if not pub_time and metadata.get("article:published_time"):
        pub_time = metadata["article:published_time"]
    if not pub_time:
        pub_time = ""

    # Body text
    body_text = ""
    if soup:
        body_text = _extract_body_text(soup)

    # IOC extraction
    ioc_combined = body_text + "\n" + (markdown or "") + "\n" + (html or "")
    full_ioc = _extract_ioc(ioc_combined, html, url)
    
    # Separate IOC indicators from threat analysis fields
    ioc = {k: full_ioc[k] for k in ["domain", "ip", "url", "email", "md5"] if k in full_ioc}
    threat_score = full_ioc.get("threat_score", 0)
    matched_keywords = full_ioc.get("matched_keywords", [])
    news_type = full_ioc.get("news_type", "新闻")
    tags = full_ioc.get("tags", [])

    result = {
        "host": host,
        "title": title,
        "time": pub_time,
        "org_url": url,
        "body_text": body_text,
        "threat_score": threat_score,
        "matched_keywords": matched_keywords,
        "news_type": news_type,
        "tags": tags,
        "ioc": ioc
    }

    return json.dumps(result, ensure_ascii=False, indent=2)


@mcp.tool(
    name="crawl_multiple_urls",
    description="Crawl multiple URL and return their content as Markdown."
)
async def crawl_multiple_urls(
    urls: list[str],
    word_count_threshold: int = 10
) -> str:
    """
    Crawl multiple URL in parallel.

    Args:
        urls: List of URL to crawl
        word_count_threshold: Minimum word count for content blocks (default: 10)
    """
    tasks = [_crawl(url) for url in urls]
    results = await asyncio.gather(*tasks)

    output_parts = []
    for i, result in enumerate(results):
        output_parts.append(f"## URL {i+1}: {urls[i]}")
        if result["success"] and result.get("markdown"):
            output_parts.append(result["markdown"][:20000])
        elif result["success"]:
            output_parts.append("(No content extracted)")
        else:
            output_parts.append(f"Failed: {result['error_message']}")
        output_parts.append("---")

    return "\n".join(output_parts) if output_parts else "No results."


@mcp.tool(
    name="search_and_crawl",
    description="Search a query using Google, then crawl and extract content from the top results."
)
async def search_and_crawl(
    query: str,
    max_results: int = 3,
    word_count_threshold: int = 10
) -> str:
    """..."""
    max_results = min(max_results, 10)
    search_url = f"https://www.google.com/search?q={query.replace(' ', '+')}"
    search_result = await _crawl(search_url)
    if not search_result["success"]:
        return f"Search failed: {search_result['error_message']}"
    links = search_result.get("links", {})
    all_links = links.get("internal", []) + links.get("external", [])
    seen = set()
    urls_to_crawl = []
    for link in all_links:
        href = link.get("href", "") if isinstance(link, dict) else str(link)
        if href and href.startswith("http") and "google.com" not in href and href not in seen:
            seen.add(href)
            urls_to_crawl.append(href)
    urls_to_crawl = urls_to_crawl[:max_results]
    output = [f"# Search: {query}", f"Found {len(urls_to_crawl)} results to crawl\n"]
    if urls_to_crawl:
        tasks = [_crawl(url) for url in urls_to_crawl]
        results = await asyncio.gather(*tasks)
        for i, (cu, result) in enumerate(zip(urls_to_crawl, results)):
            output.append(f"## Result {i+1}: {cu}")
            if result["success"] and result.get("markdown"):
                output.append(result["markdown"][:15000])
            elif result["success"]:
                output.append("(No content)")
            else:
                output.append(f"(Failed: {result['error_message']})")
            output.append("---")
    return "\n".join(output)


@mcp.tool(
    name="extract_structured_data",
    description="Extract structured data from a URL using CSS selectors."
)
async def extract_structured_data(
    url: str,
    selector: str,
    selector_type: str = "css",
    include_markdown: bool = False
) -> str:
    """..."""
    result = await _crawl(url)
    if not result["success"]:
        return f"Failed to extract: {result['error_message']}"
    html = result.get("html", "")
    if not html:
        return "No HTML content available."
    output_parts = []
    try:
        if selector_type == "css":
            from bs4 import BeautifulSoup
            soup = BeautifulSoup(html, 'html.parser')
            elements = soup.select(selector)
            output_parts.append(f"## Extracted ({len(elements)} matches for `{selector}`)")
            for i, el in enumerate(elements[:50]):
                text = el.get_text(strip=True)
                if text:
                    output_parts.append(f"{i+1}. {text[:500]}")
        elif selector_type == "xpath":
            from lxml import html as lxml_html
            tree = lxml_html.fromstring(html)
            elements = tree.xpath(selector)
            output_parts.append(f"## Extracted ({len(elements)} matches for `{selector}`)")
            for i, el in enumerate(elements[:50]):
                text = el.text_content().strip() if hasattr(el, 'text_content') else str(el).strip()
                if text:
                    output_parts.append(f"{i+1}. {text[:500]}")
    except ImportError as e:
        return f"Missing dependency: {e}"
    except Exception as e:
        return f"Error: {e}"
    if include_markdown and result.get("markdown"):
        output_parts.append("\n## Full Page Markdown\n")
        output_parts.append(result["markdown"][:30000])
    return "\n".join(output_parts) if output_parts else f"No matches for `{selector}`"


@mcp.tool(
    name="get_page_metadata",
    description="Get metadata (title, description, Open Graph tags, etc.) from a URL without full page content."
)
async def get_page_metadata(url: str) -> str:
    """..."""
    result = await _crawl(url)
    if not result["success"]:
        return f"Failed: {result['error_message']}"
    output_parts = [f"## Metadata for {url}"]
    meta = result.get("metadata", {})
    if meta:
        for k, v in meta.items():
            if v:
                output_parts.append(f"- **{k}**: {str(v)[:300]}")
    links = result.get("links", {})
    if links:
        internal = len(links.get("internal", []))
        external = len(links.get("external", []))
        output_parts.append(f"\n### Links: {internal} internal, {external} external")
    return "\n".join(output_parts)


def main():
    parser = argparse.ArgumentParser(description="Crawl4AI MCP Server")
    parser.add_argument("--sse", action="store_true", help="Run in SSE mode (HTTP server)")
    parser.add_argument("--port", type=int, default=11235, help="Port for SSE mode (default: 11235)")
    args = parser.parse_args()

    if _HAS_PLAYWRIGHT:
        print("Crawl4AI MCP: Playwright browser available — using full browser mode", file=sys.stderr)
    else:
        print("Crawl4AI MCP: Playwright browser NOT available — using HTTP-only mode (lighter, no JS rendering)",
              file=sys.stderr)

    if args.sse:
        mcp.run(transport="sse", port=args.port)
    else:
        mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
