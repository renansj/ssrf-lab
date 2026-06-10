"""
Aplicação Flask vulnerável a SSRF (Server-Side Request Forgery).
Este lab é propositalmente inseguro para fins educacionais.

Vetores de ataque:
  1. /fetch?url=   -  busca URLs arbitrárias (SSRF clássico)
  2. /generate-pdf?url=  -  gerador de PDF que busca conteúdo externo
  3. /webhook  -  registra webhook e faz requisição para validar

Autor: Renan Zapelini
"""

from flask import Flask, request, jsonify, session, make_response, redirect
import requests
import urllib.request
import re

app = Flask(__name__)
app.secret_key = "chave-super-secreta-do-lab"

# ============================================================
# Banco de dados simulado
# ============================================================
USERS = {
    "admin": {
        "password": "admin123",
        "email": "admin@corp.internal",
        "api_key": "sk-PROD-4f8a2b1c9d3e7f6a",
        "role": "administrator",
    },
    "user": {
        "password": "user123",
        "email": "user@corp.internal",
        "api_key": "sk-PROD-9x8y7z6w5v4u3t2s",
        "role": "user",
    },
}

# ============================================================
# Filtro de URLs "ingênuo"  -  facilmente contornável
# ============================================================
BLOCKED_HOSTS = [
    "127.0.0.1",
    "localhost",
    "0.0.0.0",
    "169.254.169.254",
    "metadata.google.internal",
]


def naive_filter(url):
    """
    Filtro que tenta bloquear acesso a hosts internos.
    Verifica apenas a string da URL, sem resolver DNS.
    Vulnerável a bypasses com encoding, redirecionamento e DNS rebinding.
    """
    lower = url.lower()
    for blocked in BLOCKED_HOSTS:
        if blocked in lower:
            return False
    # Bloqueia protocolo file:// (mas só se estiver explícito)
    if lower.startswith("file://"):
        return False
    return True


# ============================================================
# Rotas de autenticação
# ============================================================
@app.route("/")
def index():
    return """
    <h1>SSRF Lab  -  Aplicação Vulnerável</h1>
    <p>Endpoints disponíveis:</p>
    <ul>
        <li><code>POST /login</code>  -  autenticação</li>
        <li><code>GET /profile</code>  -  perfil do usuário (autenticado)</li>
        <li><code>GET /fetch?url=</code>  -  busca conteúdo de URL (SSRF)</li>
        <li><code>POST /generate-pdf</code>  -  gera PDF a partir de URL (SSRF)</li>
        <li><code>POST /webhook</code>  -  registra webhook (Blind SSRF)</li>
    </ul>
    <p><b>Este lab é propositalmente vulnerável. Não exponha na internet.</b></p>
    """


@app.route("/login", methods=["POST"])
def login():
    username = request.form.get("username", "")
    password = request.form.get("password", "")
    if username in USERS and USERS[username]["password"] == password:
        session["user"] = username
        return jsonify({"status": "ok", "message": f"Autenticado como {username}"})
    return jsonify({"status": "error", "message": "Credenciais inválidas"}), 401


@app.route("/profile")
def profile():
    if "user" not in session:
        return jsonify({"error": "Não autenticado"}), 401
    u = USERS[session["user"]]
    return jsonify({
        "username": session["user"],
        "email": u["email"],
        "api_key": u["api_key"],
        "role": u["role"],
    })


# ============================================================
# ENDPOINT VULNERÁVEL 1: /fetch  -  SSRF clássico
# ============================================================
@app.route("/fetch")
def fetch_url():
    """
    Busca o conteúdo de uma URL fornecida pelo usuário.
    Vulnerável a SSRF: aceita protocolos arbitrários e
    o filtro é facilmente contornável.
    """
    url = request.args.get("url", "")
    if not url:
        return jsonify({"error": "Parâmetro 'url' é obrigatório"}), 400

    # Aplica filtro ingênuo (contornável)
    if not naive_filter(url):
        return jsonify({"error": "URL bloqueada pelo filtro de segurança"}), 403

    try:
        # Usa urllib para suportar múltiplos protocolos (file://, gopher://, etc.)
        # Em produção, NUNCA fazer isso com entrada do usuário sem validação rigorosa
        resp = urllib.request.urlopen(url, timeout=5)
        content = resp.read().decode("utf-8", errors="replace")
        return jsonify({
            "url": url,
            "status_code": resp.getcode(),
            "content": content[:10000],  # Limita output
        })
    except Exception as e:
        return jsonify({"url": url, "error": str(e)}), 500


# ============================================================
# ENDPOINT VULNERÁVEL 2: /fetch-no-filter  -  sem filtro nenhum
# ============================================================
@app.route("/fetch-no-filter")
def fetch_no_filter():
    """
    Versão sem nenhum filtro  -  demonstra o caso mais simples de SSRF.
    Aceita file://, http://, qualquer coisa.
    """
    url = request.args.get("url", "")
    if not url:
        return jsonify({"error": "Parâmetro 'url' é obrigatório"}), 400

    try:
        resp = urllib.request.urlopen(url, timeout=5)
        content = resp.read().decode("utf-8", errors="replace")
        return jsonify({
            "url": url,
            "status_code": resp.getcode(),
            "content": content[:10000],
        })
    except Exception as e:
        return jsonify({"url": url, "error": str(e)}), 500


# ============================================================
# ENDPOINT VULNERÁVEL 3: /generate-pdf  -  SSRF via gerador de PDF
# ============================================================
@app.route("/generate-pdf", methods=["POST"])
def generate_pdf():
    """
    Simula um gerador de PDF que busca conteúdo de uma URL.
    Outro vetor comum de SSRF em aplicações reais.
    """
    url = request.json.get("url", "") if request.is_json else request.form.get("url", "")
    if not url:
        return jsonify({"error": "Parâmetro 'url' é obrigatório"}), 400

    if not naive_filter(url):
        return jsonify({"error": "URL bloqueada pelo filtro de segurança"}), 403

    try:
        resp = requests.get(url, timeout=5)
        return jsonify({
            "url": url,
            "status_code": resp.status_code,
            "content_type": resp.headers.get("Content-Type", ""),
            "content_preview": resp.text[:5000],
            "pdf_status": "gerado com sucesso (simulado)",
        })
    except Exception as e:
        return jsonify({"url": url, "error": str(e)}), 500


# ============================================================
# ENDPOINT VULNERÁVEL 4: /webhook  -  Blind SSRF
# ============================================================
@app.route("/webhook", methods=["POST"])
def register_webhook():
    """
    Registra um webhook e faz uma requisição de validação.
    O resultado não é retornado ao usuário (Blind SSRF).
    Útil para demonstrar detecção via timing e OOB.
    """
    url = request.json.get("url", "") if request.is_json else request.form.get("url", "")
    if not url:
        return jsonify({"error": "Parâmetro 'url' é obrigatório"}), 400

    try:
        # Faz requisição de "validação"  -  o conteúdo não é retornado
        requests.get(url, timeout=5)
        return jsonify({
            "status": "ok",
            "message": "Webhook registrado com sucesso",
            "url": url,
        })
    except requests.exceptions.Timeout:
        return jsonify({
            "status": "ok",
            "message": "Webhook registrado (timeout na validação)",
            "url": url,
        })
    except Exception as e:
        return jsonify({
            "status": "error",
            "message": f"Falha ao validar webhook: {str(e)}",
        }), 400


# ============================================================
# ENDPOINT AUXILIAR: /redirect  -  para demonstrar bypass via redirect
# ============================================================
@app.route("/redirect")
def open_redirect():
    """
    Endpoint de redirecionamento aberto.
    Usado para demonstrar bypass de filtro via 302 redirect.
    """
    target = request.args.get("target", "/")
    return redirect(target)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
