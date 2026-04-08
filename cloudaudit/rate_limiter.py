"""
CloudAudit Pro — Rate Limiter & Retry Engine
Token bucket per-service rate limiting + exponential backoff with jitter.
Prevents AWS API throttling across parallel account scans.
"""
from __future__ import annotations
import time
import random
import threading
import functools
from typing import Callable, Any
import structlog

log = structlog.get_logger()

_THROTTLE_EXCEPTIONS = (
    "ThrottlingException",
    "RequestThrottled",
    "TooManyRequestsException",
    "ProvisionedThroughputExceededException",
    "RequestLimitExceeded",
    "Throttling",
    "RateLimitExceeded",
)


class TokenBucket:
    """Thread-safe token bucket for rate limiting API calls."""

    def __init__(self, rate: float, capacity: float | None = None):
        self.rate     = rate
        self.capacity = capacity or rate * 2
        self._tokens  = self.capacity
        self._last    = time.monotonic()
        self._lock    = threading.Lock()

    def acquire(self, tokens: float = 1.0) -> None:
        while True:
            with self._lock:
                now     = time.monotonic()
                elapsed = now - self._last
                self._tokens = min(self.capacity, self._tokens + elapsed * self.rate)
                self._last   = now
                if self._tokens >= tokens:
                    self._tokens -= tokens
                    return
                wait = (tokens - self._tokens) / self.rate
            time.sleep(wait)


class GlobalRateLimiter:
    """Per-service token buckets shared across all threads."""

    def __init__(self, default_tps: float = 10.0):
        self._default = default_tps
        self._buckets: dict[str, TokenBucket] = {}
        self._lock = threading.Lock()

        # AWS service-specific conservative limits
        self._service_tps: dict[str, float] = {
            "iam":              2.0,
            "organizations":    2.0,
            "ce":               5.0,
            "cloudwatch":      10.0,
            "ec2":             10.0,
            "s3":              10.0,
            "rds":              5.0,
            "lambda":          10.0,
            "ecs":              5.0,
            "eks":              5.0,
            "compute-optimizer": 3.0,
            "securityhub":      3.0,
            "guardduty":        3.0,
            "health":           1.0,
            "support":          1.0,
            "access-analyzer":  3.0,
            "config":           5.0,
        }

    def acquire(self, service: str) -> None:
        key = service.lower()
        with self._lock:
            if key not in self._buckets:
                tps = self._service_tps.get(key, self._default)
                self._buckets[key] = TokenBucket(rate=tps)
        self._buckets[key].acquire()


# Singleton
_limiter: GlobalRateLimiter | None = None

def get_limiter(default_tps: float = 10.0) -> GlobalRateLimiter:
    global _limiter
    if _limiter is None:
        _limiter = GlobalRateLimiter(default_tps)
    return _limiter


def aws_call(
    func: Callable,
    *args,
    service: str = "aws",
    max_attempts: int = 5,
    base_delay: float = 1.0,
    **kwargs,
) -> Any:
    """
    Execute an AWS boto3 call with:
    - Service-level rate limiting (token bucket)
    - Exponential backoff with jitter on throttling
    - Structured error logging
    """
    limiter = get_limiter()
    limiter.acquire(service)

    for attempt in range(1, max_attempts + 1):
        try:
            return func(*args, **kwargs)
        except Exception as exc:
            error_code = getattr(exc, "response", {}).get("Error", {}).get("Code", "")
            if any(t in str(error_code) for t in _THROTTLE_EXCEPTIONS):
                if attempt == max_attempts:
                    log.error("throttle_max_retries", service=service, attempts=attempt)
                    raise
                delay = base_delay * (2 ** (attempt - 1)) + random.uniform(0, 1)
                log.warning("throttled_retrying", service=service, attempt=attempt, delay=round(delay, 2))
                time.sleep(delay)
            else:
                raise

    return None


def paginate(client, method: str, result_key: str, service: str = "aws", **kwargs) -> list:
    """
    Full paginator using boto3 paginators with rate limiting.
    NEVER use raw describe_* calls — always paginate.
    """
    limiter = get_limiter()
    results = []
    try:
        paginator = client.get_paginator(method)
        for page in paginator.paginate(**kwargs):
            limiter.acquire(service)
            items = page.get(result_key, [])
            results.extend(items)
    except client.exceptions.__class__.__name__ if hasattr(client, 'exceptions') else Exception:
        pass
    except Exception as exc:
        error_code = getattr(exc, "response", {}).get("Error", {}).get("Code", "")
        if "OperationNotPageable" in str(exc):
            # Fall back to single call
            limiter.acquire(service)
            resp = getattr(client, method)(**kwargs)
            results = resp.get(result_key, [])
        else:
            log.warning("paginate_error", method=method, error=str(error_code or exc))
    return results
