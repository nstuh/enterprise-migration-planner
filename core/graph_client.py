"""Resilient Microsoft Graph API Client (v1.0 & beta) with $batch, CSV Report parsing,
automatic @odata.nextLink pagination, 429 Retry-After backoff, and graceful 403 degradation.
"""

from __future__ import annotations

import csv
import io
import time
from typing import Any, Dict, List, Optional, Tuple

import requests

from core.sso_auth import EntraAuthManager


GRAPH_BASE_URL = "https://graph.microsoft.com"
MAX_BATCH_SIZE = 20


class GraphClient:
    """Enterprise Microsoft Graph client inspired by Google Migration Planner's GraphConnector."""

    def __init__(
        self,
        auth_manager: EntraAuthManager,
        max_retries: int = 4,
        timeout: int = 35,
    ) -> None:
        self.auth_manager = auth_manager
        self.max_retries = max_retries
        self.timeout = timeout
        self.session = requests.Session()
        # Tracks endpoints where the signed-in admin lacked permission or license
        self.permission_warnings: List[Dict[str, str]] = []
        self.api_call_count: int = 0

    def _build_url(self, endpoint: str, api_version: str = "v1.0") -> str:
        if endpoint.startswith("https://"):
            return endpoint
        ep = endpoint.lstrip("/")
        if ep.startswith("v1.0/") or ep.startswith("beta/"):
            return f"{GRAPH_BASE_URL}/{ep}"
        return f"{GRAPH_BASE_URL}/{api_version}/{ep}"

    def _record_warning(self, endpoint: str, status_code: int, message: str) -> None:
        for existing in self.permission_warnings:
            if existing["endpoint"] == endpoint:
                return
        self.permission_warnings.append(
            {
                "endpoint": endpoint,
                "status": str(status_code),
                "message": message[:240],
            }
        )

    def request_raw(
        self,
        method: str,
        endpoint: str,
        api_version: str = "v1.0",
        params: Optional[Dict[str, Any]] = None,
        json_body: Optional[Dict[str, Any]] = None,
        extra_headers: Optional[Dict[str, str]] = None,
        allow_redirects: bool = True,
    ) -> Optional[requests.Response]:
        """Perform an authenticated Graph request with automatic retry on 429/5xx and token refresh on 401."""
        url = self._build_url(endpoint, api_version=api_version)
        token = self.auth_manager.get_token()
        try:
            backoff = 2.0
            for attempt in range(self.max_retries):
                headers = {
                    "Authorization": f"Bearer {token}",
                    "Accept": "application/json",
                }
                if extra_headers:
                    headers.update(extra_headers)

                try:
                    self.api_call_count += 1
                    resp = self.session.request(
                        method=method,
                        url=url,
                        params=params,
                        json=json_body,
                        headers=headers,
                        timeout=self.timeout,
                        allow_redirects=allow_redirects,
                    )
                except requests.RequestException as exc:
                    if attempt == self.max_retries - 1:
                        self._record_warning(endpoint, 0, f"Network error: {exc}")
                        return None
                    time.sleep(backoff)
                    backoff *= 2
                    continue

                if resp.status_code in (200, 201, 202, 204):
                    return resp

                if resp.status_code == 401 and attempt < self.max_retries - 1:
                    try:
                        self.auth_manager.refresh_access_token()
                        token = self.auth_manager._access_token or token
                        continue
                    except Exception:
                        pass

                if resp.status_code == 429 or resp.status_code >= 500:
                    retry_after = resp.headers.get("Retry-After")
                    wait_sec = float(retry_after) if (retry_after and retry_after.isdigit()) else backoff
                    time.sleep(min(wait_sec, 30.0))
                    backoff *= 2
                    continue

                if resp.status_code in (400, 403, 404):
                    err_msg = ""
                    try:
                        err_json = resp.json().get("error", {})
                        err_msg = f"{err_json.get('code', '')}: {err_json.get('message', '')}"
                    except Exception:
                        err_msg = resp.text[:160]
                    if resp.status_code == 403:
                        self._record_warning(endpoint, 403, err_msg or "Forbidden / Insufficient scope or role")
                    return None

                return None
            return None
        finally:
            self.auth_manager.release_token(token)

    def get_json(
        self,
        endpoint: str,
        api_version: str = "v1.0",
        params: Optional[Dict[str, Any]] = None,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> Optional[Dict[str, Any]]:
        """Fetch a single JSON object from Microsoft Graph."""
        resp = self.request_raw(
            "GET",
            endpoint,
            api_version=api_version,
            params=params,
            extra_headers=extra_headers,
        )
        if resp is None:
            return None
        try:
            return resp.json()
        except Exception:
            return None

    def get_paginated(
        self,
        endpoint: str,
        api_version: str = "v1.0",
        params: Optional[Dict[str, Any]] = None,
        extra_headers: Optional[Dict[str, str]] = None,
        max_pages: int = 50,
    ) -> List[Dict[str, Any]]:
        """Fetch all items across @odata.nextLink pages."""
        items: List[Dict[str, Any]] = []
        next_url: Optional[str] = endpoint
        current_params = params
        page_count = 0

        while next_url and page_count < max_pages:
            page_count += 1
            data = self.get_json(
                next_url,
                api_version=api_version,
                params=current_params,
                extra_headers=extra_headers,
            )
            if not data:
                break
            value = data.get("value")
            if isinstance(value, list):
                items.extend(value)
            next_url = data.get("@odata.nextLink")
            current_params = None  # @odata.nextLink already includes query params

        return items

    def get_report_csv(
        self,
        report_name: str,
        period: str = "D180",
        api_version: str = "v1.0",
    ) -> List[Dict[str, str]]:
        """Fetch a Microsoft 365 Usage Report CSV (e.g., getMailboxUsageDetail) and parse rows."""
        endpoint = f"reports/{report_name}(period='{period}')"
        resp = self.request_raw(
            "GET",
            endpoint,
            api_version=api_version,
            extra_headers={"Accept": "text/csv, application/json"},
            allow_redirects=True,
        )
        if resp is None or not resp.text:
            return []

        text = resp.text.lstrip("\ufeff").strip()
        if not text or text.startswith("{"):
            return []

        reader = csv.DictReader(io.StringIO(text))
        return [dict(row) for row in reader]

    def execute_batch(
        self,
        relative_urls: List[Tuple[str, str]],
        api_version: str = "v1.0",
    ) -> Dict[str, Dict[str, Any]]:
        """Execute up to 20 GET requests per /$batch call (modeled on Google's GraphConnector).

        Args:
            relative_urls: List of (request_id, relative_url) tuples, e.g. [("u1", "/users/id/mailboxSettings")]
            api_version: "v1.0" or "beta"

        Returns:
            Dict mapping request_id -> response body dict (for status 200 items).
        """
        results: Dict[str, Dict[str, Any]] = {}
        if not relative_urls:
            return results

        for idx in range(0, len(relative_urls), MAX_BATCH_SIZE):
            chunk = relative_urls[idx : idx + MAX_BATCH_SIZE]
            pending = list(chunk)
            backoff = 2.0

            for _attempt in range(3):
                if not pending:
                    break
                batch_payload = {
                    "requests": [
                        {"id": req_id, "method": "GET", "url": rel_url}
                        for req_id, rel_url in pending
                    ]
                }
                resp = self.request_raw(
                    "POST",
                    "$batch",
                    api_version=api_version,
                    json_body=batch_payload,
                    extra_headers={"Content-Type": "application/json"},
                )
                if resp is None:
                    break

                try:
                    responses_list = resp.json().get("responses", [])
                except Exception:
                    break

                retry_queue: List[Tuple[str, str]] = []
                max_retry_after = 0.0
                url_lookup = dict(pending)

                for item in responses_list:
                    req_id = str(item.get("id", ""))
                    status = int(item.get("status", 500))
                    if status == 200 and isinstance(item.get("body"), dict):
                        results[req_id] = item["body"]
                    elif status in (429, 503, 504) and req_id in url_lookup:
                        retry_queue.append((req_id, url_lookup[req_id]))
                        headers = item.get("headers") or {}
                        ra = headers.get("Retry-After") or headers.get("retry-after")
                        if ra and str(ra).isdigit():
                            max_retry_after = max(max_retry_after, float(ra))

                pending = retry_queue
                if pending:
                    time.sleep(max(max_retry_after, backoff))
                    backoff *= 2

        return results

