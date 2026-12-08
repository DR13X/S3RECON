"""Amazon S3 provider adapter - read-only, authorized reconnaissance only."""

from __future__ import annotations

import logging
import xml.etree.ElementTree as ET
from typing import List, Optional, Tuple
from urllib.parse import quote

from s3recon.config.schema import Config
from s3recon.models.findings import (
    DEFAULT_REMEDIATIONS,
    Evidence,
    ExposureType,
    Finding,
    ObjectMetadata,
    Provider,
    RiskLevel,
)
from s3recon.providers.base import CloudProvider
from s3recon.utils.http import safe_request
from s3recon.utils.rate_limit import RateLimiter

logger = logging.getLogger(__name__)

DEFAULT_REGIONS = [
    "us-east-1",
    "us-west-2",
    "eu-west-1",
    "eu-central-1",
    "ap-southeast-1",
    "ap-northeast-1",
]


class S3Provider(CloudProvider):
    name = "s3"
    provider_enum = Provider.AWS_S3.value
    REGIONS = DEFAULT_REGIONS

    def __init__(self, config: Config, rate_limiter: Optional[RateLimiter] = None) -> None:
        super().__init__(config, rate_limiter)

    def _primary_urls(self, bucket: str) -> List[str]:
        b = quote(bucket, safe="-_.")
        return [
            f"https://{bucket}.s3.amazonaws.com/",
            f"https://s3.amazonaws.com/{b}/",
            f"https://{bucket}.s3.us-east-1.amazonaws.com/",
        ]

    def _region_urls(self, bucket: str, region: str) -> List[str]:
        b = quote(bucket, safe="-_.")
        return [
            f"https://{bucket}.s3.{region}.amazonaws.com/",
            f"https://s3.{region}.amazonaws.com/{b}/",
        ]

    def _classify(
        self, status: Optional[int], body: Optional[str], headers: dict
    ) -> Tuple[ExposureType, RiskLevel, List[str]]:
        notes: List[str] = []
        if status is None:
            return ExposureType.ERROR, RiskLevel.LOW, ["Network/timeout error while probing"]
        if status == 404:
            return ExposureType.NON_EXISTENT, RiskLevel.INFORMATIONAL, []
        if status == 403:
            return (
                ExposureType.ACCESS_DENIED,
                RiskLevel.INFORMATIONAL,
                ["Bucket appears to exist but public access is denied"],
            )
        if status == 200:
            if body and ("<ListBucketResult" in body or "<Contents" in body):
                return (
                    ExposureType.PUBLIC_LISTABLE,
                    RiskLevel.MEDIUM,
                    ["Bucket listing is publicly accessible"],
                )
            return (
                ExposureType.PUBLIC_READABLE,
                RiskLevel.HIGH,
                ["Received 200 OK — possible public read"],
            )
        if status in (301, 302, 307, 308):
            region = headers.get("x-amz-bucket-region") or headers.get("x-amz-region")
            if region:
                notes.append(f"Redirect to region {region}")
            else:
                notes.append(f"Redirect ({status}) — may indicate region mismatch")
            return ExposureType.UNKNOWN, RiskLevel.LOW, notes
        notes.append(f"Unexpected status {status}")
        return ExposureType.UNKNOWN, RiskLevel.LOW, notes

    async def _probe(self, url: str) -> Tuple[Optional[int], dict, Optional[str]]:
        ua = getattr(self.config.scan, "user_agent", None)
        status, headers, body = await safe_request(
            "HEAD",
            url,
            timeout=self.config.scan.timeout,
            rate_limiter=self.rate_limiter,
            max_retries=self.config.scan.max_retries,
            backoff_factor=self.config.scan.backoff_factor,
            user_agent=ua,
        )
        if status in (200, 403, 404) or status is None:
            if status == 200:
                status, headers, body = await safe_request(
                    "GET",
                    url,
                    timeout=self.config.scan.timeout,
                    rate_limiter=self.rate_limiter,
                    max_retries=self.config.scan.max_retries,
                    backoff_factor=self.config.scan.backoff_factor,
                    user_agent=ua,
                )
            return status, headers or {}, body
        if status in (301, 302, 307, 308):
            return status, headers or {}, body
        if status in (400, 405):
            return await safe_request(
                "GET",
                url,
                timeout=self.config.scan.timeout,
                rate_limiter=self.rate_limiter,
                max_retries=self.config.scan.max_retries,
                backoff_factor=self.config.scan.backoff_factor,
                user_agent=ua,
            )
        return status, headers or {}, body

    async def check_existence(self, name: str) -> Finding:
        evidence = Evidence(method="HEAD/GET", url=None)
        status = None
        headers: dict = {}
        body = None
        used_url = None

        for url in self._primary_urls(name):
            status, headers, body = await self._probe(url)
            used_url = url
            if status is None:
                continue
            if status in (200, 403, 404):
                break
            if status in (301, 302, 307, 308):
                region = headers.get("x-amz-bucket-region") or headers.get("x-amz-region")
                if region:
                    for rurl in self._region_urls(name, region):
                        status, headers, body = await self._probe(rurl)
                        used_url = rurl
                        if status in (200, 403, 404):
                            break
                break

        if status is None or status in (301, 302, 307, 308):
            for region in self.REGIONS:
                for url in self._region_urls(name, region):
                    status, headers, body = await self._probe(url)
                    used_url = url
                    if status in (200, 403, 404):
                        break
                if status in (200, 403, 404):
                    break

        evidence.status_code = status
        evidence.response_headers = headers or {}
        evidence.response_snippet = body
        evidence.url = used_url
        evidence.method = "GET" if body else "HEAD"

        finding_type, risk, notes_parts = self._classify(status, body, headers or {})
        remediation = DEFAULT_REMEDIATIONS.get(
            finding_type, DEFAULT_REMEDIATIONS[ExposureType.UNKNOWN]
        )
        return Finding(
            target=name,
            provider=Provider.AWS_S3,
            finding_type=finding_type,
            risk_level=risk,
            evidence=evidence,
            remediation=remediation,
            notes="; ".join(notes_parts) if notes_parts else None,
        )

    async def list_objects(self, name: str, max_keys: int = 50) -> List[ObjectMetadata]:
        max_keys = min(max_keys, self.config.safety.max_objects_listed)
        objects: List[ObjectMetadata] = []
        ua = getattr(self.config.scan, "user_agent", None)
        url = f"https://{name}.s3.amazonaws.com/?list-type=2&max-keys={max_keys}"
        status, _, body = await safe_request(
            "GET",
            url,
            timeout=self.config.scan.timeout,
            rate_limiter=self.rate_limiter,
            user_agent=ua,
        )
        if status != 200 or not body:
            return objects
        try:
            root = ET.fromstring(body)
            ns = {"s3": "http://s3.amazonaws.com/doc/2006-03-01/"}
            contents = root.findall(".//s3:Contents", ns) or root.findall(".//Contents")
            for item in contents[:max_keys]:
                key_el = item.find("s3:Key", ns) or item.find("Key")
                size_el = item.find("s3:Size", ns) or item.find("Size")
                mod_el = item.find("s3:LastModified", ns) or item.find("LastModified")
                etag_el = item.find("s3:ETag", ns) or item.find("ETag")
                key = key_el.text if key_el is not None else None
                if not key:
                    continue
                size = int(size_el.text) if size_el is not None and size_el.text else None
                objects.append(
                    ObjectMetadata(
                        name=key,
                        size=size,
                        last_modified=mod_el.text if mod_el is not None else None,
                        etag=(
                            etag_el.text.strip('"')
                            if etag_el is not None and etag_el.text
                            else None
                        ),
                    )
                )
        except ET.ParseError as exc:
            logger.debug("Failed to parse S3 listing XML for %s: %s", name, exc)
        return objects

    def build_candidate_names(self, seed: str, wordlist: Optional[List[str]] = None) -> List[str]:
        seed = seed.lower().strip().replace(" ", "-").replace("_", "-")
        base = seed.split(".")[0] if "." in seed else seed
        candidates = {
            seed,
            base,
            f"{base}-backup",
            f"{base}-backups",
            f"{base}-dev",
            f"{base}-prod",
            f"{base}-staging",
            f"{base}-assets",
            f"{base}-static",
            f"{base}-media",
            f"{base}-data",
            f"{base}-logs",
            f"{base}-public",
            f"{base}-private",
            f"backup-{base}",
            f"assets-{base}",
            f"{base}-s3",
            f"{base}-files",
            f"{base}-uploads",
        }
        if wordlist:
            for word in wordlist:
                w = word.strip().lower()
                if w:
                    candidates.add(f"{base}-{w}")
                    candidates.add(f"{w}-{base}")
                    candidates.add(w)
        return sorted(
            c
            for c in candidates
            if 3 <= len(c) <= 63 and c.replace("-", "").replace(".", "").isalnum()
        )
