
import base64
import hashlib
import json
import secrets
import threading
import webbrowser
import os
from http.server import HTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlencode, urlparse, parse_qs

import requests

# -------------------------------------------------
# AWS COGNITO CONFIGURATION
# -------------------------------------------------

REGION = os.getenv("AWS_REGION", "us-east-2")

CLIENT_ID = os.environ["COGNITO_CLIENT_ID"]

COGNITO_DOMAIN = os.environ["COGNITO_DOMAIN"].rstrip("/")

REDIRECT_URI = os.getenv(
    "REDIRECT_URI",
    "http://localhost:3000/callback"
)

TOKEN_FILE = "tokens.json"

# -------------------------------------------------
# PKCE GENERATION
# -------------------------------------------------

code_verifier = secrets.token_urlsafe(64)

challenge_bytes = hashlib.sha256(
    code_verifier.encode("ascii")
).digest()

code_challenge = base64.urlsafe_b64encode(
    challenge_bytes
).rstrip(b"=").decode("ascii")

state = secrets.token_urlsafe(32)

# -------------------------------------------------
# AUTHORIZATION URL
# -------------------------------------------------

auth_params = {
    "response_type": "code",
    "client_id": CLIENT_ID,
    "redirect_uri": REDIRECT_URI,
    "scope": "openid email",
    "state": state,
    "code_challenge": code_challenge,
    "code_challenge_method": "S256",
    "prompt": "login"
}

authorization_url = (
    f"{COGNITO_DOMAIN}/oauth2/authorize?"
    + urlencode(auth_params)
)

# -------------------------------------------------
# LOCAL CALLBACK SERVER
# -------------------------------------------------

class CallbackHandler(BaseHTTPRequestHandler):

    def log_message(self, format, *args):
        # Avoid logging authorization codes in the URL.
        pass

    def do_GET(self):

        parsed_url = urlparse(self.path)

        if parsed_url.path != "/callback":
            self.send_error(404)
            return

        params = parse_qs(parsed_url.query)

        if "error" in params:
            self.server.result = {
                "error": params["error"][0]
            }
            self.send_response(400)
            self.end_headers()
            self.wfile.write(
                b"Authentication failed. Check your terminal."
            )
            return

        received_state = params.get("state", [""])[0]

        if not secrets.compare_digest(received_state, state):
            self.server.result = {
                "error": "Invalid OAuth state"
            }
            self.send_error(400, "Invalid state")
            return

        authorization_code = params.get("code", [None])[0]

        if not authorization_code:
            self.server.result = {
                "error": "Authorization code missing"
            }
            self.send_error(400)
            return

        # Exchange authorization code for tokens.

        token_response = requests.post(
            f"{COGNITO_DOMAIN}/oauth2/token",
            data={
                "grant_type": "authorization_code",
                "client_id": CLIENT_ID,
                "code": authorization_code,
                "redirect_uri": REDIRECT_URI,
                "code_verifier": code_verifier
            },
            headers={
                "Content-Type": "application/x-www-form-urlencoded"
            },
            timeout=20
        )

        if token_response.status_code != 200:
            self.server.result = {
                "error": token_response.text
            }
            self.send_error(400, "Token exchange failed")
            return

        tokens = token_response.json()

        # Store tokens locally for subsequent API testing.

        with open(TOKEN_FILE, "w", encoding="utf-8") as file:
            json.dump(tokens, file, indent=4)

        self.server.result = {
            "success": True,
            "expires_in": tokens.get("expires_in")
        }

        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()

        self.wfile.write(
            b"<h1>Authentication successful!</h1>"
            b"<p>You can close this browser tab and return to PowerShell.</p>"
        )


# -------------------------------------------------
# START AUTHENTICATION
# -------------------------------------------------

print("\n===================================")
print(" SecureTasks Cognito Authentication")
print("===================================\n")

print("Starting local callback server...")

server = HTTPServer(
    ("127.0.0.1", 3000),
    CallbackHandler
)

print("Opening Cognito sign-in page...\n")

webbrowser.open(authorization_url)

print("Please sign in using your Cognito account.")
print("Waiting for authentication callback...\n")

server.handle_request()
server.server_close()

if server.result and server.result.get("success"):

    print("SUCCESS: Cognito authentication completed.")

    print(
        "Token expiration period:",
        server.result["expires_in"],
        "seconds"
    )

    print(f"Tokens saved locally to {TOKEN_FILE}")

else:
    print("Authentication failed:")
    print(server.result)

print("\nAuthentication process finished.")
