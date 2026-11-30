#!/usr/bin/env python3
"""Development helper to generate ECDSA P-256 keypairs and sign '{card_public_id}:{challenge_nonce}' for Swagger testing.

Examples:
  # 1. Generate a device ECDSA P-256 keypair (saves PEM files optionally and prints JSON-ready public_key_pem)
  python backend/scripts/dev_sign_helper.py keygen --save-private device_private.pem

  # 2. Sign a validator tap challenge for Swagger POST /validations/tap
  python backend/scripts/dev_sign_helper.py sign \\
      --private-key-file device_private.pem \\
      --card-public-id MAC-9F3A21 \\
      --challenge-nonce nonce-001
"""

from __future__ import annotations

import argparse
import json
import secrets
import sys
import uuid
from pathlib import Path

BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from app.core.crypto import (  # noqa: E402
    generate_ecdsa_p256_keypair,
    sign_message,
)


def _cmd_keygen(args: argparse.Namespace) -> None:
    private_pem, public_pem = generate_ecdsa_p256_keypair()

    if args.save_private:
        private_path = Path(args.save_private)
        private_path.write_text(private_pem, encoding="utf-8")
        print(f"Saved private key to: {private_path}")

    if args.save_public:
        public_path = Path(args.save_public)
        public_path.write_text(public_pem, encoding="utf-8")
        print(f"Saved public key to: {public_path}")

    print("\n=== ECDSA P-256 PRIVATE KEY PEM (keep local) ===")
    print(private_pem.strip())
    print("\n=== ECDSA P-256 PUBLIC KEY PEM ===")
    print(public_pem.strip())
    print("\n=== JSON-ESCAPED public_key_pem (paste into Swagger POST /cards/provision) ===")
    print(json.dumps({"public_key_pem": public_pem, "device_model": "Swagger Dev Device"}, indent=2))


def _cmd_sign(args: argparse.Namespace) -> None:
    if args.private_key_file:
        private_pem = Path(args.private_key_file).read_text(encoding="utf-8")
    elif args.private_key_pem:
        private_pem = args.private_key_pem
    else:
        raise SystemExit("Provide either --private-key-file or --private-key-pem.")

    card_public_id = args.card_public_id.strip().upper()
    challenge_nonce = (args.challenge_nonce or secrets.token_hex(16)).strip()
    canonical_message = f"{card_public_id}:{challenge_nonce}"
    device_signature = sign_message(
        canonical_message,
        private_pem,
        output_format=args.format,
    )

    output = {
        "canonical_message": canonical_message,
        "card_public_id": card_public_id,
        "challenge_nonce": challenge_nonce,
        "idempotency_key": str(uuid.uuid4()),
        "device_signature": device_signature,
    }
    print(json.dumps(output, indent=2))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="ECDSA P-256 key generation and tap signing helper for Cartão Macaé Digital Swagger testing.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    keygen_parser = subparsers.add_parser(
        "keygen",
        help="Generate a new ECDSA P-256 (SECP256R1) keypair.",
    )
    keygen_parser.add_argument(
        "--save-private",
        default=None,
        help="Optional file path to save the generated private key PEM.",
    )
    keygen_parser.add_argument(
        "--save-public",
        default=None,
        help="Optional file path to save the generated public key PEM.",
    )
    keygen_parser.set_defaults(func=_cmd_keygen)

    sign_parser = subparsers.add_parser(
        "sign",
        help="Sign canonical string '{card_public_id}:{challenge_nonce}' using an ECDSA P-256 private key.",
    )
    sign_parser.add_argument(
        "--private-key-file",
        default=None,
        help="Path to the device ECDSA P-256 private key PEM file.",
    )
    sign_parser.add_argument(
        "--private-key-pem",
        default=None,
        help="Inline device ECDSA P-256 private key PEM string.",
    )
    sign_parser.add_argument(
        "--card-public-id",
        required=True,
        help="Card public identifier (e.g. MAC-9F3A21).",
    )
    sign_parser.add_argument(
        "--challenge-nonce",
        default=None,
        help="Validator-generated challenge nonce (auto-generated if omitted).",
    )
    sign_parser.add_argument(
        "--format",
        choices=("raw", "der"),
        default="raw",
        help="ECDSA signature binary format before base64url encoding (default: raw IEEE P1363).",
    )
    sign_parser.set_defaults(func=_cmd_sign)

    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
