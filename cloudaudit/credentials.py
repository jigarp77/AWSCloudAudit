"""
CloudAudit Pro — STS Credential Cache
Caches assumed-role sessions per account to avoid hitting STS rate limits.
Sessions are reused until 5 minutes before expiry.
"""
from __future__ import annotations
import threading
from datetime import datetime, timezone, timedelta
from typing import Optional
import boto3
import structlog

log = structlog.get_logger()


class CredentialCache:
    """Thread-safe STS AssumeRole session cache with automatic refresh."""

    def __init__(self, source_session: boto3.Session, external_id: str = ""):
        self._source   = source_session
        self._external = external_id
        self._cache:   dict[str, dict] = {}
        self._lock     = threading.Lock()
        self._sts      = source_session.client("sts")

    def get_session(self, role_arn: str, region: str, session_name: str = "CloudAuditSession") -> boto3.Session:
        """Return a boto3 Session for the given role ARN, refreshing if needed."""
        cache_key = f"{role_arn}:{region}"

        with self._lock:
            cached = self._cache.get(cache_key)
            if cached and self._is_valid(cached):
                creds = cached["credentials"]
                return boto3.Session(
                    aws_access_key_id=creds["AccessKeyId"],
                    aws_secret_access_key=creds["SecretAccessKey"],
                    aws_session_token=creds["SessionToken"],
                    region_name=region,
                )

            # Assume role
            assume_kwargs: dict = {
                "RoleArn":         role_arn,
                "RoleSessionName": session_name,
                "DurationSeconds": 3600,
            }
            if self._external:
                assume_kwargs["ExternalId"] = self._external

            try:
                resp = self._sts.assume_role(**assume_kwargs)
            except Exception as exc:
                log.error("assume_role_failed", role_arn=role_arn, error=str(exc))
                raise

            self._cache[cache_key] = {
                "credentials": resp["Credentials"],
                "expiry":      resp["Credentials"]["Expiration"],
            }
            creds = resp["Credentials"]
            log.debug("assumed_role", role_arn=role_arn, region=region)
            return boto3.Session(
                aws_access_key_id=creds["AccessKeyId"],
                aws_secret_access_key=creds["SecretAccessKey"],
                aws_session_token=creds["SessionToken"],
                region_name=region,
            )

    @staticmethod
    def _is_valid(cached: dict) -> bool:
        """True if session has > 5 minutes remaining."""
        expiry = cached["expiry"]
        if expiry.tzinfo is None:
            expiry = expiry.replace(tzinfo=timezone.utc)
        margin = datetime.now(timezone.utc) + timedelta(minutes=5)
        return expiry > margin

    def invalidate(self, role_arn: str, region: str) -> None:
        key = f"{role_arn}:{region}"
        with self._lock:
            self._cache.pop(key, None)

    def get_caller_identity(self) -> dict:
        return self._sts.get_caller_identity()
