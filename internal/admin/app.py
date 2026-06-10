"""
Painel administrativo interno  -  NÃO deveria ser acessível externamente.
Simula um serviço interno que confia na rede (sem autenticação).
"""

from flask import Flask, jsonify

app = Flask(__name__)

# Flag secreta  -  só deveria ser acessível internamente
SECRET_FLAG = "FLAG{ssrf_internal_admin_compromised_2026}"

@app.route("/")
def index():
    return jsonify({
        "service": "Internal Admin Panel",
        "version": "3.2.1",
        "status": "running",
        "warning": "INTERNAL USE ONLY  -  not exposed to the internet",
        "flag": SECRET_FLAG,
        "admin_actions": [
            "/users",
            "/config",
            "/secrets",
        ],
    })


@app.route("/users")
def users():
    return jsonify({
        "users": [
            {"id": 1, "username": "admin", "role": "superadmin", "email": "admin@corp.internal"},
            {"id": 2, "username": "deploy-bot", "role": "service-account", "token": "ghp_R3alT0k3nTh4tSh0uldN3v3rL34k"},
            {"id": 3, "username": "backup-svc", "role": "service-account", "token": "glpat-xxxxxxxxxxxxxxxxxxxx"},
        ]
    })


@app.route("/config")
def config():
    return jsonify({
        "database": {
            "host": "db.corp.internal",
            "port": 5432,
            "username": "app_prod",
            "password": "Pr0d_P@ssw0rd_2026!",
            "database": "production",
        },
        "redis": {
            "host": "redis",
            "port": 6379,
            "password": None,
        },
        "secrets": {
            "jwt_secret": "super-secret-jwt-key-that-should-never-leak",
            "encryption_key": "aes256-key-0x4f8a2b1c9d3e7f6a",
        },
    })


@app.route("/secrets")
def secrets():
    return jsonify({
        "aws_access_key_id": "AKIAIOSFODNN7EXAMPLE",
        "aws_secret_access_key": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        "stripe_secret_key": "sk_live_51234567890abcdef",
        "sendgrid_api_key": "SG.xxxxxxxxxxxxxxxxxxxx",
    })


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8081)
