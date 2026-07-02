#!/usr/bin/env python3

import hashlib
import subprocess
import sys
from pathlib import Path


SELF_SIGNED = True
HOSTNAME = "example.local"
CERT = None
KEY = None


def sha256_fingerprint(path: str) -> str:
    digest = hashlib.sha256(Path(path).read_bytes()).hexdigest()
    return ":".join(digest[i:i + 2] for i in range(0, len(digest), 2))


def prepare_tls_cert(
    self_signed: bool,
    hostname: str,
    cert: str | None = None,
    key: str | None = None,
) -> tuple[str, str]:
    if self_signed:
        print(f"==> Generating self-signed cert for {hostname}...")

        cert_path = Path.cwd() / "tls.crt"
        key_path = Path.cwd() / "tls.key"

        if cert_path.exists() or key_path.exists():
            print("Error: tls.crt or tls.key already exists in this directory.", file=sys.stderr)
            sys.exit(1)

        cmd = [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(key_path),
            "-out",
            str(cert_path),
            "-days",
            "365",
            "-subj",
            f"/CN={hostname}/O=EXAMPLE/C=US",
            "-addext",
            f"subjectAltName=DNS:{hostname},DNS:EXAMPLE.com",
        ]

        try:
            subprocess.run(
                cmd,
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                text=True,
            )
        except FileNotFoundError:
            print("Error: openssl not found in PATH", file=sys.stderr)
            sys.exit(1)
        except subprocess.CalledProcessError as e:
            print("Error: failed to generate self-signed certificate", file=sys.stderr)
            if e.stderr:
                print(e.stderr, file=sys.stderr)
            sys.exit(1)

        if not cert_path.is_file():
            print(f"Error: cert was not created: {cert_path}", file=sys.stderr)
            sys.exit(1)

        if not key_path.is_file():
            print(f"Error: key was not created: {key_path}", file=sys.stderr)
            sys.exit(1)

        print(f"Generated: CN={hostname}, valid 365 days")
        print(f"Cert path: {cert_path}")
        print(f"Key path:  {key_path}")
        print(f"Cert SHA256: {sha256_fingerprint(str(cert_path))}")
        print(f"Key SHA256:  {sha256_fingerprint(str(key_path))}")

        return str(cert_path), str(key_path)

    if not cert or not key:
        print("Error: CERT and KEY must be provided when SELF_SIGNED is false", file=sys.stderr)
        sys.exit(1)

    cert_path = Path(cert)
    key_path = Path(key)

    for file_path in (cert_path, key_path):
        if not file_path.is_file():
            print(f"Error: File not found: {file_path}", file=sys.stderr)
            sys.exit(1)

    print(f"Using cert: {cert_path}")
    print(f"Using key:  {key_path}")
    print(f"Cert SHA256: {sha256_fingerprint(str(cert_path))}")
    print(f"Key SHA256:  {sha256_fingerprint(str(key_path))}")

    return str(cert_path), str(key_path)


def main() -> None:
    cert_path, key_path = prepare_tls_cert(
        self_signed=SELF_SIGNED,
        hostname=HOSTNAME,
        cert=CERT,
        key=KEY,
    )

    print()
    print("Ready to use TLS artifacts:")
    print(f"CERT={cert_path}")
    print(f"KEY={key_path}")


if __name__ == "__main__":
    main()
