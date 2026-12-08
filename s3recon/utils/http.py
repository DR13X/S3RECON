"""Safe HTTP client helpers with retries, timeouts, and shared client support."""

from __future__ import annotations

import asyncio
import logging
from typing import Dict, Optional, Tuple

import httpx

from s3recon.utils.rate_limit import RateLimiter

logger = logging.getLogger(__name__)

DEFAULT_HEADERS = {
    "User-Agent": "S3RECON/1.1 (+https://github.com/DR13X/S3RECON)",
    "Accept": "*/*",
}

_client: Optional[httpx.AsyncClient] = None
_client_lock = asyncio.Lock()


async def get_client(timeout: float = 10.0) -> httpx.AsyncClient:
    global _client
    async with _client_lock:
        if _client is None or _client.is_closed:
            _client = httpx.AsyncClient(
                timeout=timeout,
                follow_redirects=False,
                verify=True,
                limits=httpx.Limits(max_connections=50, max_keepalive_connections=20),
            )
        return _client


async def close_client() -> None:
    global _client
    async with _client_lock:
        if _client is not None and not _client.is_closed:
            await _client.aclose()
        _client = None


async def safe_request(
    method: str,
    url: str,
    *,
    timeout: float = 10.0,
    rate_limiter: Optional[RateLimiter] = None,
    max_retries: int = 2,
    backoff_factor: float = 0.5,
    headers: Optional[Dict[str, str]] = None,
    allow_redirects: bool = False,
    user_agent: Optional[str] = None,
) -> Tuple[Optional[int], Dict[str, str], Optional[str]]:
    """Perform a safe HTTP request. Never sends Authorization headers.

    Returns (status_code, headers_lower, body_snippet_or_error).
    """
    if rate_limiter:
        await rate_limiter.acquire()

    merged_headers = {**DEFAULT_HEADERS, **(headers or {})}
    if user_agent:
        merged_headers["User-Agent"] = user_agent
    merged_headers.pop("Authorization", None)
    merged_headers.pop("authorization", None)

    last_exc: Optional[Exception] = None
    for attempt in range(max_retries + 1):
        try:
            client = await get_client(timeout=timeout)
            resp = await client.request(
                method.upper(),
                url,
                headers=merged_headers,
                follow_redirects=allow_redirects,
            )
            body_snippet = None
            if resp.content and len(resp.content) < 8192:
                try:
                    body_snippet = resp.text[:2048]
                except Exception:
                    body_snippet = None
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            return resp.status_code, hdrs, body_snippet
        except (httpx.TimeoutException, httpx.NetworkError, httpx.HTTPError) as exc:
            last_exc = exc
            if attempt < max_retries:
                delay = backoff_factor * (2**attempt)
                logger.debug("Request to %s failed (%s), retrying in %.1fs", url, exc, delay)
                await asyncio.sleep(delay)
            else:
                logger.debug("Request to %s ultimately failed: %s", url, exc)
    return None, {}, str(last_exc) if last_exc else "unknown error"
