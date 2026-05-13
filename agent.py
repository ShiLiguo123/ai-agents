#!/usr/bin/env python3
"""
🌐 Crawl4AI Security Agent — 独立版
基于 DeepSeek API 的智能网页爬取 + IOC 提取工具。

用法:
  python3 agent.py "爬取 https://thehackernews.com/... 并保存"
  python3 agent.py --url https://example.com
  python3 agent.py --interactive
"""
import asyncio, json, os, sys, argparse, readline, hashlib
from datetime import datetime

# Add tools to path
_TOOLS_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "tools")
sys.path.insert(0, _TOOLS_DIR)

# ── Config ──────────────────────────────────────────────────────────
CONFIG_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "config.json")
with open(CONFIG_PATH) as f:
    CONFIG = json.load(f)

API_BASE = CONFIG["api"]["base_url"]
API_KEY = CONFIG["api"]["api_key"]
MODEL = CONFIG["api"]["model"]
OUTPUT_DIR = CONFIG.get("output_dir", "/home/shi/project_js")
MAX_CONCURRENCY = CONFIG.get("max_crawl_concurrency", 3)
CRAWL_TIMEOUT = CONFIG.get("crawl_timeout", 30)

# ── LLM Client ──────────────────────────────────────────────────────
from openai import OpenAI

_client = None
def get_client():
    global _client
    if _client is None:
        _client = OpenAI(base_url=API_BASE, api_key=API_KEY)
    return _client


def llm_chat(messages: list, tools: list = None) -> str:
    """Call DeepSeek API."""
    kwargs = {"model": MODEL, "messages": messages}
    if tools:
        kwargs["tools"] = tools
        kwargs["tool_choice"] = "auto"
    
    client = get_client()
    resp = client.chat.completions.create(**kwargs)
    return resp.choices[0].message


# ── Tool Definitions (for LLM function calling) ─────────────────────
TOOL_DEFS = [
    {
        "type": "function",
        "function": {
            "name": "crawl_url",
            "description": "爬取一个网页，提取结构化内容（标题、时间、正文）并自动进行IOC威胁情报分析（提取IP、域名、URL、邮箱、MD5哈希）。适用于新闻、安全文章、博客等。",
            "parameters": {
                "type": "object",
                "properties": {
                    "url": {"type": "string", "description": "要爬取的网页完整URL"}
                },
                "required": ["url"]
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "crawl_urls_batch",
            "description": "批量爬取多个网页，每个都进行IOC分析。",
            "parameters": {
                "type": "object",
                "properties": {
                    "urls": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "要爬取的URL列表"
                    }
                },
                "required": ["urls"]
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "save_result",
            "description": "保存爬取结果到本地文件。每次爬取后会自动调用此函数。",
            "parameters": {
                "type": "object",
                "properties": {
                    "data": {"type": "object", "description": "爬取结果JSON数据"},
                    "filename": {"type": "string", "description": "文件名（可选）"}
                },
                "required": ["data"]
            }
        }
    }
]

_SYSTEM_PROMPT = """你是一个网络安全情报爬虫助手。你的核心能力：

1. 爬取网页：使用 crawl_url 工具获取网页内容，自动提取标题、发布时间、正文
2. IOC分析：自动提取文章中的威胁指标（IP、域名、URL、邮箱、MD5）
3. 威胁评估：给出威胁评分、匹配关键词、新闻类型、威胁标签
4. 结果保存：自动将结果保存为JSON文件

每次爬取后，你要：
- 向用户展示结果摘要（标题、评分、类型、IOC数量、标签）
- 告知文件保存路径
- 如果用户问IOC详情，展示具体的IOC内容

注意：如果用户只是问IOC详情，不要重新爬取，直接从已有结果中读取。"""


# ── Tool Implementations ────────────────────────────────────────────
from crawl_tool import crawl_url as _crawl_url, save_result as _save_result, format_result

async def handle_tool_call(name: str, args: dict) -> str:
    """Execute a tool and return result string."""
    if name == "crawl_url":
        url = args["url"]
        data = await _crawl_url(url, CRAWL_TIMEOUT)
        fp = _save_result(data, OUTPUT_DIR)
        summary = format_result(data, verbose=True)
        return f"{summary}\n   保存至: {fp}\n\n完整JSON:\n{json.dumps(data, ensure_ascii=False, indent=2)}"
    
    elif name == "crawl_urls_batch":
        urls = args["urls"]
        from crawl_tool import crawl_urls
        results = await crawl_urls(urls, OUTPUT_DIR, CRAWL_TIMEOUT, MAX_CONCURRENCY)
        lines = [f"批量爬取完成: {len(results)}个"]
        for r in results:
            if r.get("error"):
                lines.append(f"  ❌ {r['org_url'][:60]}: {r['error']}")
            else:
                lines.append(f"  ✅ {r['host']} - {r['title'][:50]}")
        return "\n".join(lines)
    
    return f"未知工具: {name}"


# ── Main Agent Loop ─────────────────────────────────────────────────
async def run_single(user_input: str):
    """Run agent for a single user input."""
    messages = [
        {"role": "system", "content": _SYSTEM_PROMPT},
        {"role": "user", "content": user_input}
    ]
    
    print(f"\n🔍 思考中...")
    msg = llm_chat(messages, TOOL_DEFS)
    
    if hasattr(msg, 'tool_calls') and msg.tool_calls:
        for tc in msg.tool_calls:
            name = tc.function.name
            args = json.loads(tc.function.arguments)
            print(f"🛠 调用工具: {name}")
            result = await handle_tool_call(name, args)
            print(f"\n{result}\n")
            
            # Feed result back to LLM for final response
            messages.append(msg)
            messages.append({
                "role": "tool",
                "tool_call_id": tc.id,
                "content": result
            })
        
        final = llm_chat(messages)
        if final.content:
            print(final.content)
    elif msg.content:
        print(msg.content)


async def interactive():
    """Interactive chat mode."""
    messages = [{"role": "system", "content": _SYSTEM_PROMPT}]
    print(f"\n{'='*50}")
    print(f"🌐 Crawl4AI 安全情报代理 (模型: {MODEL})")
    print(f"📁 输出目录: {OUTPUT_DIR}")
    print(f"输入 'exit' 退出, 'help' 查看命令")
    print(f"{'='*50}\n")
    
    while True:
        try:
            user = input(">>> ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\n再见！")
            break
        
        if not user: continue
        if user.lower() in ("exit", "quit", "q"): break
        if user.lower() == "help":
            print("可用命令:")
            print("  爬取 <URL>          爬取网页并分析IOC")
            print("  批量爬取 <URL1> ...  批量爬取多个网页")
            print("  exit                退出")
            continue
        
        messages.append({"role": "user", "content": user})
        print(f"\n🔍 思考中...")
        msg = llm_chat(messages, TOOL_DEFS)
        
        if hasattr(msg, 'tool_calls') and msg.tool_calls:
            for tc in msg.tool_calls:
                name = tc.function.name
                args = json.loads(tc.function.arguments)
                print(f"🛠 调用工具: {name}")
                result = await handle_tool_call(name, args)
                print(f"\n{result}\n")
                messages.append(msg)
                messages.append({
                    "role": "tool",
                    "tool_call_id": tc.id,
                    "content": result
                })
            final = llm_chat(messages)
            if final.content:
                print(final.content)
                messages.append({"role": "assistant", "content": final.content})
        elif msg.content:
            print(msg.content)
            messages.append({"role": "assistant", "content": msg.content})


# ── Entry Point ─────────────────────────────────────────────────────
def main():
    parser = argparse.ArgumentParser(description="Crawl4AI 安全情报代理")
    parser.add_argument("prompt", nargs="?", help='指令，如 "爬取 https://example.com"')
    parser.add_argument("--url", help="直接爬取单个URL")
    parser.add_argument("--urls", help="批量爬取（逗号分隔的URL列表）")
    parser.add_argument("--interactive", "-i", action="store_true", help="交互模式")
    parser.add_argument("--output", "-o", help="输出目录 (默认: /home/shi/project_js)")
    args = parser.parse_args()
    
    global OUTPUT_DIR
    if args.output:
        OUTPUT_DIR = args.output
    
    if args.url:
        asyncio.run(run_single(f"爬取 {args.url} 并保存结果"))
    elif args.urls:
        urls = [u.strip() for u in args.urls.split(",") if u.strip()]
        asyncio.run(run_single(f"批量爬取这些URL: {json.dumps(urls)} 并保存结果"))
    elif args.prompt:
        asyncio.run(run_single(args.prompt))
    elif args.interactive:
        asyncio.run(interactive())
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
