"""
Mock do serviço de metadados AWS (169.254.169.254).
Simula as respostas do IMDSv1 para demonstrar exfiltração de credenciais via SSRF.

Em um ambiente real na AWS, este serviço roda em 169.254.169.254 e retorna
informações sensíveis sobre a instância, incluindo credenciais IAM temporárias.
"""

from flask import Flask, request

app = Flask(__name__)

# Credenciais IAM falsas (simulam o que uma instância EC2 real retornaria)
FAKE_CREDENTIALS = {
    "Code": "Success",
    "LastUpdated": "2026-06-10T12:00:00Z",
    "Type": "AWS-HMAC",
    "AccessKeyId": "ASIAFAKEKEY123456789",
    "SecretAccessKey": "FakeSecretKey+AbCdEfGhIjKlMnOpQrStUvWxYz",
    "Token": "FakeSessionToken//////////long-token-value-that-simulates-real-sts-token-abcdef123456",
    "Expiration": "2026-06-10T18:00:00Z",
}


@app.route("/")
def root():
    return "1.0\n2007-01-19\n2007-03-01\n2009-04-04\nlatest"


@app.route("/latest")
def latest():
    return "dynamic\nmeta-data\nuser-data"


@app.route("/latest/meta-data")
@app.route("/latest/meta-data/")
def meta_data():
    return "\n".join([
        "ami-id",
        "ami-launch-index",
        "hostname",
        "iam/",
        "instance-id",
        "instance-type",
        "local-hostname",
        "local-ipv4",
        "public-hostname",
        "public-ipv4",
        "security-groups",
    ])


@app.route("/latest/meta-data/ami-id")
def ami_id():
    return "ami-0abcdef1234567890"


@app.route("/latest/meta-data/instance-id")
def instance_id():
    return "i-0123456789abcdef0"


@app.route("/latest/meta-data/instance-type")
def instance_type():
    return "t3.medium"


@app.route("/latest/meta-data/local-hostname")
def local_hostname():
    return "ip-10-0-1-42.ec2.internal"


@app.route("/latest/meta-data/local-ipv4")
def local_ipv4():
    return "10.0.1.42"


@app.route("/latest/meta-data/public-hostname")
def public_hostname():
    return "ec2-54-123-45-67.compute-1.amazonaws.com"


@app.route("/latest/meta-data/public-ipv4")
def public_ipv4():
    return "54.123.45.67"


@app.route("/latest/meta-data/hostname")
def hostname():
    return "ip-10-0-1-42.ec2.internal"


@app.route("/latest/meta-data/security-groups")
def security_groups():
    return "prod-web-sg\nprod-internal-sg"


@app.route("/latest/meta-data/iam")
@app.route("/latest/meta-data/iam/")
def iam():
    return "info\nsecurity-credentials/"


@app.route("/latest/meta-data/iam/info")
def iam_info():
    import json
    return json.dumps({
        "Code": "Success",
        "InstanceProfileArn": "arn:aws:iam::123456789012:instance-profile/prod-web-role",
        "InstanceProfileId": "AIPAFAKEPROFILEID",
    })


@app.route("/latest/meta-data/iam/security-credentials")
@app.route("/latest/meta-data/iam/security-credentials/")
def iam_roles():
    return "prod-web-role"


@app.route("/latest/meta-data/iam/security-credentials/prod-web-role")
def iam_credentials():
    import json
    return json.dumps(FAKE_CREDENTIALS)


@app.route("/latest/user-data")
def user_data():
    return """#!/bin/bash
# Script de inicialização da instância
export DB_HOST=db.corp.internal
export DB_PASS=Pr0d_P@ssw0rd_2026!
export SECRET_KEY=super-secret-app-key
aws s3 cp s3://corp-secrets/prod.env /opt/app/.env
"""


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=80)
