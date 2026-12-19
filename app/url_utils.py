"""
網址擷取與安全查核工具。
目前提供 URL 擷取、受限轉址與 WHOIS 網域年齡查詢。
"""
import ipaddress
import re
import socket
from datetime import datetime, timezone
from urllib.parse import urlparse

import requests

URL_PATTERN = re.compile(r"https?://[^\\s<>\\u3000\\u3001\\u3002\\uff0c\\uff1b\\uff09\\uff01\\uff1f\\\"']+", re.IGNORECASE)


def extract_urls(text: str | None) -> list[str]:
    """從訊息文字擷取 HTTP(S) 網址，並移除常見句尾標點。"""
    if not text:
        return []
    urls = []
    for match in URL_PATTERN.findall(text):
        candidate = match.rstrip(".,;:!?)]}，。；：！？）】〉」』")
        if candidate and candidate not in urls:
            urls.append(candidate)
    return urls


def _is_public_host(hostname: str) -> bool:
    """拒絕 localhost、私有、保留及 link-local IP，降低 SSRF 風險。"""
    if not hostname:
        return False
    if hostname.lower() in {"localhost", "localhost.localdomain"}:
        return False
    try:
        addresses = {ipaddress.ip_address(hostname)}
    except ValueError:
        try:
            addresses = {
                ipaddress.ip_address(item[4][0])
                for item in socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
            }
        except (OSError, ValueError):
            return False
    return bool(addresses) and all(address.is_global for address in addresses)


def safe_expand_url(url: str) -> str | None:
    """只允許 HTTP(S) 公開主機，逐跳檢查 redirect，並限制每次請求 3 秒。"""
    current = url
    session = requests.Session()
    try:
        for _ in range(5):
            parsed = urlparse(current)
            if parsed.scheme not in {"http", "https"} or not _is_public_host(parsed.hostname or ""):
                return None
            response = session.get(
                current,
                timeout=3,
                stream=True,
                verify=True,
                allow_redirects=False,
                headers={"User-Agent": "ScamGuardAI/1.0"},
            )
            try:
                if response.is_redirect or response.is_permanent_redirect:
                    location = response.headers.get("Location")
                    if not location:
                        return None
                    from urllib.parse import urljoin
                    current = urljoin(current, location)
                    continue
                return response.url
            finally:
                response.close()
        return None
    except requests.RequestException:
        return None
    finally:
        session.close()


def extract_domain_age_days(url: str) -> int | None:
    """以 python-whois 查詢網域註冊天數；查無資料或失敗時回傳 None。"""
    try:
        import whois

        domain = urlparse(url).hostname
        if not domain:
            return None
        created = whois.whois(domain).creation_date
        if isinstance(created, list):
            created = created[0]
        if created is None:
            return None
        if created.tzinfo is None:
            created = created.replace(tzinfo=timezone.utc)
        return (datetime.now(timezone.utc) - created.astimezone(timezone.utc)).days
    except Exception:
        return None
