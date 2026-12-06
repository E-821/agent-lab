"""Build a synthetic demo repo; fake secrets are assembled at runtime."""
import os
import sys


def build(d):
    os.makedirs(os.path.join(d, "app"), exist_ok=True)
    w = lambda p, s: open(os.path.join(d, p), "w").write(s)
    w("app/config.py", f'AWS_KEY = "{"AKIA" + "Q7ZB3KLM9TRW2XYD"}"\n'
                       f'DB_URL = "postgres://admin:{"hunter" + "2Pass"}@db.internal/app"\n'
                       'password = "changeme"\n'
                       f'SESSION = "{"k8Jd93Lx0QwPz7VbN2mT5cRyH1fGaE4u"}"\n')
    w("deploy.env", f"GITHUB_TOKEN={'ghp_' + 'aB3' * 12}\n")
    w("key.pem", "-----BEGIN RSA " + "PRIVATE KEY-----\nMIIBOg...\n")
    w("README.md", "Set password = \"${DB_PASSWORD}\" in your env.\n")


if __name__ == "__main__":
    build(sys.argv[1])
