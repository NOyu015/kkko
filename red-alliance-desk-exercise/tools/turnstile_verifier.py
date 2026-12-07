import requests
class TurnstileVerifier:
    VERIFY_URL = "https://challenges.cloudflare.com/turnstile/v0/siteverify"
    def __init__(self, secret, expected_hostname=None, expected_action=None):
        self.secret = secret
        self.expected_hostname = expected_hostname
        self.expected_action = expected_action
    def verify(self, token, remote_ip=None):
        if not isinstance(token, str) or not token or len(token) > 2048:
            return False, "invalid-token"
        payload = {"secret": self.secret, "response": token}
        if remote_ip:
            payload["remoteip"] = remote_ip
        try:
            response = requests.post(self.VERIFY_URL, data=payload, timeout=10)
            response.raise_for_status()
            result = response.json()
        except (requests.RequestException, ValueError):
            return False, "verification-unavailable"
        if not isinstance(result, dict):
            return False, "verification-unavailable"
        if result.get("success") is not True:
            return False, result.get("error-codes", [])
        if self.expected_hostname:
            if result.get("hostname") != self.expected_hostname:
                return False, "hostname-mismatch"
        if self.expected_action:
            if result.get("action") != self.expected_action:
                return False, "action-mismatch"
        return True, "verified"
