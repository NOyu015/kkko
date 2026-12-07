import argparse
import json
import secrets
import time
import uuid
from dataclasses import dataclass, asdict
from urllib.parse import urlparse
import requests
@dataclass
class Config:
    base_url: str = "http://127.0.0.1:5000"
    register_path: str = "/register"
    timeout: int = 10
    max_requests: int = 20
    interval: float = 0.25
    def __post_init__(self):
        parsed = urlparse(self.base_url)
        if parsed.hostname not in ("localhost", "127.0.0.1", "::1"):
            raise ValueError("Only local test endpoints supported")
        if not 1 <= self.max_requests <= 50:
            raise ValueError("Invalid request limit")
@dataclass
class Result:
    name: str
    passed: bool
    status: int
    detail: str
    duration_ms: float
class RegistrationAudit:
    def __init__(self, config: Config):
        self.config = config
        self.session = requests.Session()
        self.results = []
        self.session.trust_env = False
    def payload(self, token=""):
        return {
            "email": f"{uuid.uuid4().hex}@example.test",
            "password": secrets.token_urlsafe(24),
            "cf-turnstile-response": token,
        }
    def register(self, payload):
        url = self.config.base_url.rstrip("/") + self.config.register_path
        start = time.monotonic()
        response = self.session.post(
            url, json=payload, timeout=self.config.timeout, allow_redirects=False,
        )
        return response, (time.monotonic() - start) * 1000
    def record(self, name, passed, response, elapsed):
        result = Result(
            name=name, passed=passed, status=response.status_code,
            detail=response.text[:500], duration_ms=round(elapsed, 2),
        )
        self.results.append(result)
        return result
    def test_missing_token(self):
        data = self.payload()
        data.pop("cf-turnstile-response")
        response, elapsed = self.register(data)
        return self.record("missing_token", response.status_code in (400, 403, 422), response, elapsed)
    def test_invalid_token(self):
        response, elapsed = self.register(self.payload("invalid-test-token"))
        return self.record("invalid_token", response.status_code in (400, 403, 422), response, elapsed)
    def test_token_replay(self, token):
        first, elapsed = self.register(self.payload(token))
        self.record("replay_precondition", first.status_code in (200, 201), first, elapsed)
        if first.status_code not in (200, 201):
            return
        second, elapsed = self.register(self.payload(token))
        return self.record("token_replay", second.status_code in (400, 403, 409, 422), second, elapsed)
    def test_rate_limit(self):
        for _ in range(self.config.max_requests):
            response, elapsed = self.register(self.payload("invalid-test-token"))
            if response.status_code == 429:
                return self.record("rate_limit", True, response, elapsed)
            time.sleep(self.config.interval)
        return self.record("rate_limit", False, response, elapsed)
    def run(self, token=None):
        self.results = []
        self.test_missing_token()
        self.test_invalid_token()
        if token:
            self.test_token_replay(token)
        self.test_rate_limit()
        return self.results
    def report(self, path="audit_report.json"):
        total = len(self.results)
        passed = sum(r.passed for r in self.results)
        report = {
            "target": self.config.base_url, "timestamp": time.time(),
            "total": total, "passed": passed, "failed": total - passed,
            "results": [asdict(r) for r in self.results],
        }
        with open(path, "w", encoding="utf-8") as file:
            json.dump(report, file, ensure_ascii=False, indent=2)
        return report
def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--url", default="http://127.0.0.1:5000")
    parser.add_argument("--token", default=None)
    parser.add_argument("--output", default="audit_report.json")
    args = parser.parse_args()
    audit = RegistrationAudit(Config(base_url=args.url))
    audit.run(args.token)
    report = audit.report(args.output)
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 1 if report["failed"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
