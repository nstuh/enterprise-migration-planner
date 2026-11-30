"""Microsoft Entra ID Single Sign-On (Delegated Admin PKCE & Device Code) + App-Only Auth Manager.

Supports:
1. Interactive Browser Single Sign-On (OAuth2 Authorization Code Flow with PKCE S256)
   - Zero-setup using Microsoft Graph Command Line Tools multi-tenant public client ID
     (`14d82eec-204b-4c2f-b7e8-296a70dab67e`) or any custom Partner/Customer App ID.
   - Spins up an ephemeral loopback HTTP listener on `http://localhost:<free_port>`
     and opens the system browser with `prompt=select_account` (or `consent`).
2. Device Code Single Sign-On (OAuth2 Device Authorization Grant)
   - Ideal when the customer/test tenant admin session is in a separate browser profile
     or incognito window.
3. App-Only Client Credentials Flow (`client_id` + `client_secret`)
   - Compatible with Google Migration Planner's unattended background service principal mode.
4. Automatic Refresh Token rotation & local session cache.
"""

from __future__ import annotations

import base64
import hashlib
import http.server
import json
import os
import queue
import secrets
import socket
import threading
import time
import urllib.parse
import webbrowser
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Dict, List, Optional, Set, Tuple

import requests


# Official Microsoft Graph Command Line Tools / Graph PowerShell Public Client ID
# Pre-registered globally across all Microsoft Entra ID tenants with http://localhost redirect support
DEFAULT_PUBLIC_CLIENT_ID = "14d82eec-204b-4c2f-b7e8-296a70dab67e"

# Secondary well-known Microsoft Azure CLI Public Client ID (fallback if needed)
AZURE_CLI_PUBLIC_CLIENT_ID = "04b07795-8ddb-461a-bbee-02f9e1bf7b46"

# Scope Profiles for Delegated Admin Sign-In
SCOPE_PROFILES: Dict[str, List[str]] = {
    "full_discovery": [
        "openid",
        "profile",
        "email",
        "offline_access",
        "User.Read.All",
        "Directory.Read.All",
        "Organization.Read.All",
        "Domain.Read.All",
        "Group.Read.All",
        "Application.Read.All",
        "RoleManagement.Read.Directory",
        "Policy.Read.All",
        "AuditLog.Read.All",
        "Reports.Read.All",
        "Place.Read.All",
        "Sites.Read.All",
        "Team.ReadBasic.All",
        "Channel.ReadBasic.All",
        "DeviceManagementManagedDevices.Read.All",
        "DeviceManagementConfiguration.Read.All",
        "DelegatedPermissionGrant.ReadWrite.All",
    ],
    "core_least_privilege": [
        "openid",
        "profile",
        "email",
        "offline_access",
        "User.Read.All",
        "Directory.Read.All",
        "Reports.Read.All",
        "Policy.Read.All",
        "AuditLog.Read.All",
    ],
    "permission_lifecycle": [
        "openid",
        "profile",
        "email",
        "offline_access",
        "User.Read",
        "Directory.Read.All",
        "Organization.Read.All",
        "Application.ReadWrite.All",
        "DelegatedPermissionGrant.ReadWrite.All",
    ],
    "minimal_bootstrap": [
        "openid",
        "profile",
        "email",
        "offline_access",
        "User.Read",
        "Directory.Read.All",
    ],
}

SESSION_CACHE_PATH = Path.home() / ".enterprise_migration_planner_session.json"


def decode_jwt_payload(token: str) -> Dict:
    """Decode the payload of a JWT without requiring external crypto verification."""
    try:
        parts = token.split(".")
        if len(parts) < 2:
            return {}
        payload_b64 = parts[1]
        padding = "=" * (-len(payload_b64) % 4)
        decoded_bytes = base64.urlsafe_b64decode(payload_b64 + padding)
        return json.loads(decoded_bytes.decode("utf-8"))
    except Exception:
        return {}


@dataclass
class AuthSessionInfo:
    """Metadata about the currently authenticated Microsoft Entra session."""

    auth_mode: str  # "delegated_sso", "device_code_sso", or "app_only"
    tenant_id: str
    client_id: str
    user_display_name: str = ""
    user_principal_name: str = ""
    granted_scopes: Set[str] = field(default_factory=set)
    granted_roles: Set[str] = field(default_factory=set)
    expires_at: float = 0.0
    token_type: str = "Bearer"

    @property
    def all_permissions(self) -> Set[str]:
        return self.granted_scopes | self.granted_roles

    def has_permission(self, perm: str) -> bool:
        perms_lower = {p.lower() for p in self.all_permissions}
        return perm.lower() in perms_lower


class EntraAuthManager:
    """Unified Microsoft Entra ID authentication manager supporting SSO (PKCE & Device Code) and App-Only."""

    def __init__(
        self,
        tenant_id: str = "organizations",
        client_id: str = DEFAULT_PUBLIC_CLIENT_ID,
        client_secret: Optional[str] = None,
        concurrency: int = 8,
    ) -> None:
        self.tenant_id = (tenant_id or "organizations").strip()
        self.client_id = (client_id or DEFAULT_PUBLIC_CLIENT_ID).strip()
        self.client_secret = client_secret.strip() if client_secret else None
        self.concurrency = max(1, concurrency)

        self._access_token: Optional[str] = None
        self._refresh_token: Optional[str] = None
        self._id_token: Optional[str] = None
        self._expires_at: float = 0.0
        self._auth_mode: str = "app_only" if self.client_secret else "delegated_sso"
        self._lock = threading.Lock()
        self._token_pool: queue.Queue[str] = queue.Queue(maxsize=self.concurrency)
        self.session_info: Optional[AuthSessionInfo] = None

    # ------------------------------------------------------------------
    # PKCE Helpers
    # ------------------------------------------------------------------
    @staticmethod
    def _generate_pkce_pair() -> Tuple[str, str]:
        """Return (code_verifier, code_challenge) using SHA-256 S256."""
        verifier = secrets.token_urlsafe(64)
        digest = hashlib.sha256(verifier.encode("ascii")).digest()
        challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
        return verifier, challenge

    @staticmethod
    def _find_free_port() -> int:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            return s.getsockname()[1]

    # ------------------------------------------------------------------
    # 1. Interactive Browser Single Sign-On (Authorization Code + PKCE)
    # ------------------------------------------------------------------
    def sign_in_interactive_sso(
        self,
        scopes: Optional[List[str]] = None,
        login_hint: Optional[str] = None,
        prompt_admin_consent: bool = False,
        timeout_seconds: int = 180,
        status_callback: Optional[Callable[[str], None]] = None,
    ) -> AuthSessionInfo:
        """Launch system browser for 1-click Microsoft Entra Single Sign-On using PKCE."""
        requested_scopes = scopes or SCOPE_PROFILES["full_discovery"]
        code_verifier, code_challenge = self._generate_pkce_pair()
        state = secrets.token_urlsafe(24)
        port = self._find_free_port()
        redirect_uri = f"http://localhost:{port}"

        callback_result: Dict[str, Optional[str]] = {
            "code": None,
            "error": None,
            "error_description": None,
            "state": None,
        }
        callback_event = threading.Event()

        class _OAuthCallbackHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args) -> None:
                pass  # Silence console HTTP logs

            def do_GET(self) -> None:
                parsed = urllib.parse.urlparse(self.path)
                params = urllib.parse.parse_qs(parsed.query)

                if "code" in params or "error" in params:
                    callback_result["code"] = params.get("code", [None])[0]
                    callback_result["error"] = params.get("error", [None])[0]
                    callback_result["error_description"] = params.get(
                        "error_description", [None]
                    )[0]
                    callback_result["state"] = params.get("state", [None])[0]

                    success = callback_result["code"] is not None
                    status_title = (
                        "Single Sign-On Successful"
                        if success
                        else "Authentication Failed"
                    )
                    status_color = "#10b981" if success else "#ef4444"
                    detail_msg = (
                        "Connected to Microsoft Entra ID. You can close this browser tab and return to Enterprise Migration Planner."
                        if success
                        else f"Error: {callback_result['error']} — {callback_result['error_description']}"
                    )

                    html = f"""<!DOCTYPE html>
<html>
<head>
  <meta charset="utf-8">
  <title>{status_title}</title>
  <style>
    body {{
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: #0f172a; color: #f8fafc;
      display: flex; align-items: center; justify-content: center;
      height: 100vh; margin: 0;
    }}
    .card {{
      background: #1e293b; border: 1px solid #334155;
      border-radius: 12px; padding: 36px 44px; max-width: 500px;
      text-align: center; box-shadow: 0 20px 25px -5px rgba(0,0,0,0.4);
    }}
    .badge {{
      display: inline-block; width: 54px; height: 54px; line-height: 54px;
      border-radius: 50%; background: {status_color}22; color: {status_color};
      font-size: 28px; font-weight: bold; margin-bottom: 16px;
    }}
    h1 {{ font-size: 22px; margin: 0 0 12px 0; }}
    p {{ color: #94a3b8; font-size: 15px; line-height: 1.5; margin: 0; }}
  </style>
</head>
<body>
  <div class="card">
    <div class="badge">{'✓' if success else '✕'}</div>
    <h1>{status_title}</h1>
    <p>{detail_msg}</p>
  </div>
  <script>setTimeout(function(){{ window.close(); }}, 2500);</script>
</body>
</html>"""
                    body = html.encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    callback_event.set()
                else:
                    self.send_response(204)
                    self.end_headers()

        server = http.server.HTTPServer(("127.0.0.1", port), _OAuthCallbackHandler)
        server_thread = threading.Thread(target=server.serve_forever, daemon=True)
        server_thread.start()

        try:
            authority_tenant = self.tenant_id or "organizations"
            authorize_url = (
                f"https://login.microsoftonline.com/{authority_tenant}/oauth2/v2.0/authorize"
            )
            query_params = {
                "client_id": self.client_id,
                "response_type": "code",
                "redirect_uri": redirect_uri,
                "response_mode": "query",
                "scope": " ".join(requested_scopes),
                "state": state,
                "code_challenge": code_challenge,
                "code_challenge_method": "S256",
                "prompt": "consent" if prompt_admin_consent else "select_account",
            }
            if login_hint:
                query_params["login_hint"] = login_hint.strip()

            full_auth_url = f"{authorize_url}?{urllib.parse.urlencode(query_params)}"
            if status_callback:
                status_callback(
                    f"Opening browser for Microsoft Single Sign-On (listening on {redirect_uri})..."
                )

            webbrowser.open(full_auth_url)

            if not callback_event.wait(timeout=timeout_seconds):
                raise TimeoutError(
                    f"Single Sign-On timed out after {timeout_seconds} seconds waiting for browser callback."
                )

            if callback_result["error"]:
                raise RuntimeError(
                    f"Microsoft SSO returned error '{callback_result['error']}': "
                    f"{callback_result.get('error_description', '')}"
                )

            if callback_result["state"] != state:
                raise RuntimeError("OAuth2 state mismatch during SSO callback.")

            auth_code = callback_result["code"]
            if not auth_code:
                raise RuntimeError("No authorization code received from Microsoft SSO.")

            if status_callback:
                status_callback("Exchanging authorization code for Microsoft Graph token...")

            token_url = (
                f"https://login.microsoftonline.com/{authority_tenant}/oauth2/v2.0/token"
            )
            token_data = {
                "client_id": self.client_id,
                "grant_type": "authorization_code",
                "code": auth_code,
                "redirect_uri": redirect_uri,
                "code_verifier": code_verifier,
                "scope": " ".join(requested_scopes),
            }
            if self.client_secret:
                token_data["client_secret"] = self.client_secret

            resp = requests.post(token_url, data=token_data, timeout=30)
            if resp.status_code != 200:
                raise RuntimeError(
                    f"Token exchange failed (HTTP {resp.status_code}): {resp.text}"
                )

            payload = resp.json()
            self._auth_mode = "delegated_sso"
            return self._apply_token_payload(payload, save_cache=True)

        finally:
            server.shutdown()
            server.server_close()

    # ------------------------------------------------------------------
    # 2. Device Code Single Sign-On (For Isolated/Incognito Browser Profiles)
    # ------------------------------------------------------------------
    def start_device_code_flow(
        self, scopes: Optional[List[str]] = None
    ) -> Dict[str, str]:
        """Initiate an OAuth2 Device Code flow and return user_code + verification_uri."""
        requested_scopes = scopes or SCOPE_PROFILES["full_discovery"]
        authority_tenant = self.tenant_id or "organizations"
        device_url = (
            f"https://login.microsoftonline.com/{authority_tenant}/oauth2/v2.0/devicecode"
        )
        resp = requests.post(
            device_url,
            data={
                "client_id": self.client_id,
                "scope": " ".join(requested_scopes),
            },
            timeout=20,
        )
        if resp.status_code != 200:
            raise RuntimeError(
                f"Failed to initiate Device Code SSO (HTTP {resp.status_code}): {resp.text}"
            )
        return resp.json()

    def poll_device_code_flow(
        self,
        device_flow_data: Dict[str, str],
        cancel_event: Optional[threading.Event] = None,
    ) -> AuthSessionInfo:
        """Poll Microsoft Entra token endpoint until the user completes Device Code sign-in."""
        authority_tenant = self.tenant_id or "organizations"
        token_url = (
            f"https://login.microsoftonline.com/{authority_tenant}/oauth2/v2.0/token"
        )
        interval = int(device_flow_data.get("interval", 5))
        expires_in = int(device_flow_data.get("expires_in", 900))
        deadline = time.time() + expires_in
        device_code = device_flow_data["device_code"]

        while time.time() < deadline:
            if cancel_event and cancel_event.is_set():
                raise RuntimeError("Device Code sign-in cancelled by user.")

            time.sleep(interval)
            resp = requests.post(
                token_url,
                data={
                    "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
                    "client_id": self.client_id,
                    "device_code": device_code,
                },
                timeout=20,
            )
            data = resp.json()
            if resp.status_code == 200 and "access_token" in data:
                self._auth_mode = "device_code_sso"
                return self._apply_token_payload(data, save_cache=True)

            err = data.get("error")
            if err == "authorization_pending":
                continue
            elif err == "slow_down":
                interval += 5
                continue
            else:
                raise RuntimeError(
                    f"Device Code authentication failed: {err} ({data.get('error_description', '')})"
                )

        raise TimeoutError("Device Code sign-in expired before completion.")

    # ------------------------------------------------------------------
    # 3. App-Only Client Credentials Flow (Service Principal)
    # ------------------------------------------------------------------
    def sign_in_app_only(self) -> AuthSessionInfo:
        """Authenticate using OAuth2 client_credentials (client_id + client_secret)."""
        if not self.client_secret:
            raise ValueError("client_secret is required for App-Only authentication.")
        if not self.tenant_id or self.tenant_id in ("organizations", "common"):
            raise ValueError(
                "A specific Tenant ID or domain (e.g. contoso.onmicrosoft.com) is required for App-Only authentication."
            )

        token_url = (
            f"https://login.microsoftonline.com/{self.tenant_id}/oauth2/v2.0/token"
        )
        resp = requests.post(
            token_url,
            data={
                "client_id": self.client_id,
                "client_secret": self.client_secret,
                "scope": "https://graph.microsoft.com/.default",
                "grant_type": "client_credentials",
            },
            timeout=30,
        )
        if resp.status_code != 200:
            raise RuntimeError(
                f"App-Only authentication failed (HTTP {resp.status_code}): {resp.text}"
            )
        self._auth_mode = "app_only"
        return self._apply_token_payload(resp.json(), save_cache=False)

    # ------------------------------------------------------------------
    # Token Management, Refresh, & Concurrency Pool (like Google's TokenManager)
    # ------------------------------------------------------------------
    def _apply_token_payload(
        self, payload: Dict, save_cache: bool = True
    ) -> AuthSessionInfo:
        with self._lock:
            self._access_token = payload["access_token"]
            if payload.get("refresh_token"):
                self._refresh_token = payload["refresh_token"]
            if payload.get("id_token"):
                self._id_token = payload["id_token"]

            expires_in = int(payload.get("expires_in", 3600))
            self._expires_at = time.time() + expires_in

            access_claims = decode_jwt_payload(self._access_token)
            id_claims = decode_jwt_payload(self._id_token) if self._id_token else {}

            resolved_tid = (
                access_claims.get("tid")
                or id_claims.get("tid")
                or self.tenant_id
            )
            if resolved_tid and resolved_tid not in ("organizations", "common"):
                self.tenant_id = resolved_tid

            upn = (
                access_claims.get("upn")
                or access_claims.get("unique_name")
                or id_claims.get("preferred_username")
                or id_claims.get("email")
                or ("Service Principal (App-Only)" if self._auth_mode == "app_only" else "")
            )
            display_name = (
                access_claims.get("name")
                or id_claims.get("name")
                or upn
            )

            scp_claim = access_claims.get("scp", "")
            if not scp_claim and payload.get("scope"):
                scp_claim = payload["scope"]
            scopes = set(scp_claim.split()) if isinstance(scp_claim, str) else set()
            roles = set(access_claims.get("roles", []))

            self.session_info = AuthSessionInfo(
                auth_mode=self._auth_mode,
                tenant_id=resolved_tid,
                client_id=self.client_id,
                user_display_name=display_name,
                user_principal_name=upn,
                granted_scopes=scopes,
                granted_roles=roles,
                expires_at=self._expires_at,
            )

            # Refill concurrency pool
            while not self._token_pool.empty():
                try:
                    self._token_pool.get_nowait()
                except queue.Empty:
                    break
            for _ in range(self.concurrency):
                self._token_pool.put(self._access_token)

            if save_cache and self._refresh_token:
                self._save_session_cache()

            return self.session_info

    def refresh_access_token(self) -> AuthSessionInfo:
        """Refresh the current access token using refresh_token (SSO) or client_credentials (App-Only)."""
        if self._auth_mode == "app_only" and self.client_secret:
            return self.sign_in_app_only()

        if not self._refresh_token:
            raise RuntimeError("No refresh_token available; please sign in again.")

        authority_tenant = self.tenant_id or "organizations"
        token_url = (
            f"https://login.microsoftonline.com/{authority_tenant}/oauth2/v2.0/token"
        )
        data = {
            "client_id": self.client_id,
            "grant_type": "refresh_token",
            "refresh_token": self._refresh_token,
        }
        if self.client_secret:
            data["client_secret"] = self.client_secret

        resp = requests.post(token_url, data=data, timeout=30)
        if resp.status_code != 200:
            raise RuntimeError(
                f"Failed to refresh SSO token (HTTP {resp.status_code}): {resp.text}"
            )
        return self._apply_token_payload(resp.json(), save_cache=True)

    def get_token(self) -> str:
        """Acquire a valid access token from the concurrency pool, auto-refreshing 5 mins before expiry."""
        token = self._token_pool.get()
        if time.time() >= (self._expires_at - 300):
            try:
                self.refresh_access_token()
                token = self._access_token or token
            except Exception:
                pass
        return token

    def release_token(self, token: str) -> None:
        """Return a token slot to the concurrency pool."""
        try:
            self._token_pool.put_nowait(self._access_token or token)
        except queue.Full:
            pass

    # ------------------------------------------------------------------
    # Persistent Session Cache (So Admin Doesn't Have to Re-Auth Every Run)
    # ------------------------------------------------------------------
    def _save_session_cache(self) -> None:
        try:
            cache_obj = {
                "auth_mode": self._auth_mode,
                "tenant_id": self.tenant_id,
                "client_id": self.client_id,
                "refresh_token": self._refresh_token,
                "id_token": self._id_token,
                "saved_at": time.time(),
            }
            SESSION_CACHE_PATH.write_text(json.dumps(cache_obj, indent=2), encoding="utf-8")
            os.chmod(SESSION_CACHE_PATH, 0o600)
        except Exception:
            pass

    def try_restore_cached_session(self) -> Optional[AuthSessionInfo]:
        """Attempt to restore and refresh a previously cached SSO session."""
        if not SESSION_CACHE_PATH.exists():
            return None
        try:
            cache_obj = json.loads(SESSION_CACHE_PATH.read_text(encoding="utf-8"))
            self.tenant_id = cache_obj.get("tenant_id", self.tenant_id)
            self.client_id = cache_obj.get("client_id", self.client_id)
            self._refresh_token = cache_obj.get("refresh_token")
            self._id_token = cache_obj.get("id_token")
            self._auth_mode = cache_obj.get("auth_mode", "delegated_sso")
            if not self._refresh_token:
                return None
            return self.refresh_access_token()
        except Exception:
            return None

    def clear_cached_session(self) -> None:
        """Sign out and remove cached tokens."""
        self._access_token = None
        self._refresh_token = None
        self._id_token = None
        self.session_info = None
        try:
            if SESSION_CACHE_PATH.exists():
                SESSION_CACHE_PATH.unlink()
        except Exception:
            pass

