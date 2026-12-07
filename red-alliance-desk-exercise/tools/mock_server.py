import time
import threading
from collections import defaultdict, deque
from flask import Flask, request, jsonify
RATE_LIMIT = 10
RATE_WINDOW = 60
TEST_TOKEN = "local-valid-test-token"


def create_app():
    app = Flask(__name__)
    lock = threading.Lock()
    used_tokens = set()
    accounts = set()
    request_history = defaultdict(deque)

    @app.post("/register")
    def register():
        ip = request.remote_addr
        now = time.monotonic()
        with lock:
            history = request_history[ip]
            while history and now - history[0] > RATE_WINDOW:
                history.popleft()
            if len(history) >= RATE_LIMIT:
                return jsonify(error="rate-limit"), 429
            history.append(now)
            data = request.get_json(silent=True)
            if not isinstance(data, dict):
                return jsonify(error="invalid-input"), 400
            token = data.get("cf-turnstile-response")
            email = data.get("email")
            password = data.get("password")
            if not token:
                return jsonify(error="missing-token"), 400
            if token != TEST_TOKEN:
                return jsonify(error="invalid-token"), 403
            if token in used_tokens:
                return jsonify(error="token-replay"), 409
            if not isinstance(email, str) or not email or not isinstance(password, str) or not password:
                return jsonify(error="invalid-input"), 400
            if email in accounts:
                return jsonify(error="duplicate-account"), 409
            used_tokens.add(token)
            accounts.add(email)
            return jsonify(status="registered", email=email), 201
    return app


app = create_app()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
