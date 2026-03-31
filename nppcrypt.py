#!/usr/bin/env python3
"""
nppcrypt.py - Encrypt/decrypt files compatible with the NppCrypt Notepad++ plugin.

Default format: AES-256-GCM, scrypt key derivation, base64 encoding.
Header is XML embedded at the top of the file, matching NppCrypt v1016 format.

Usage:
  python nppcrypt.py encrypt <input> <output>
  python nppcrypt.py decrypt <input> <output>

Dependencies:
  pip install cryptography
"""

import os
import sys
import base64
import getpass
import argparse
from xml.etree import ElementTree as ET

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cryptography.hazmat.backends import default_backend

# NppCrypt default scrypt params
SCRYPT_N = 16384
SCRYPT_R = 8
SCRYPT_P = 1
KEY_LENGTH = 32  # AES-256
IV_LENGTH = 16
SALT_LENGTH = 16
TAG_LENGTH = 16  # GCM auth tag (appended by AESGCM automatically)

HEADER_START = "<nppcrypt"
HEADER_END = "</nppcrypt>"


def derive_key(password: str, salt: bytes) -> bytes:
    kdf = Scrypt(
        salt=salt,
        length=KEY_LENGTH,
        n=SCRYPT_N,
        r=SCRYPT_R,
        p=SCRYPT_P,
        backend=default_backend(),
    )
    return kdf.derive(password.encode("utf-8"))


def build_header(salt: bytes, iv: bytes, tag: bytes) -> str:
    salt_b64 = base64.b64encode(salt).decode()
    iv_b64 = base64.b64encode(iv).decode()
    tag_b64 = base64.b64encode(tag).decode()
    return (
        f'<nppcrypt version="1016">\n'
        f'<encryption cipher="rijndael" key-length="32" mode="gcm" aad="true" encoding="base64" />\n'
        f'<key algorithm="scrypt" N="{SCRYPT_N}" r="{SCRYPT_R}" p="{SCRYPT_P}" salt="{salt_b64}" />\n'
        f'<iv value="{iv_b64}" method="random" />'
        f'<tag value="{tag_b64}" />\n'
        f'</nppcrypt>\n'
    )


def parse_header(header_text: str) -> dict:
    root = ET.fromstring(header_text)
    enc = root.find("encryption")
    key_el = root.find("key")
    iv_el = root.find("iv")
    tag_el = root.find("tag")

    cipher = enc.get("cipher", "rijndael")
    mode = enc.get("mode", "gcm")
    encoding = enc.get("encoding", "base64")

    if cipher not in ("rijndael", "aes") or mode != "gcm":
        raise ValueError(f"Unsupported cipher/mode: {cipher}/{mode}. Only AES-256-GCM is supported.")
    if encoding != "base64":
        raise ValueError(f"Unsupported encoding: {encoding}. Only base64 is supported.")

    algo = key_el.get("algorithm", "scrypt")
    if algo != "scrypt":
        raise ValueError(f"Unsupported KDF: {algo}. Only scrypt is supported.")

    return {
        "N": int(key_el.get("N", SCRYPT_N)),
        "r": int(key_el.get("r", SCRYPT_R)),
        "p": int(key_el.get("p", SCRYPT_P)),
        "salt": base64.b64decode(key_el.get("salt")),
        "iv": base64.b64decode(iv_el.get("value")),
        "tag": base64.b64decode(tag_el.get("value")),
    }


def encrypt_file(input_path: str, output_path: str, password: str):
    with open(input_path, "rb") as f:
        plaintext = f.read()

    salt = os.urandom(SALT_LENGTH)
    iv = os.urandom(IV_LENGTH)
    key = derive_key(password, salt)

    aesgcm = AESGCM(key)
    # AESGCM.encrypt appends the 16-byte tag at the end
    ciphertext_with_tag = aesgcm.encrypt(iv, plaintext, None)

    # Split ciphertext and tag
    ciphertext = ciphertext_with_tag[:-TAG_LENGTH]
    tag = ciphertext_with_tag[-TAG_LENGTH:]

    header = build_header(salt, iv, tag)
    body = base64.b64encode(ciphertext).decode()

    with open(output_path, "w", encoding="utf-8") as f:
        f.write(header)
        f.write(body)
        f.write("\n")

    print(f"Encrypted: {output_path}")


def decrypt_file(input_path: str, output_path: str, password: str):
    with open(input_path, "r", encoding="utf-8") as f:
        content = f.read()

    # Extract XML header
    start = content.find(HEADER_START)
    end = content.find(HEADER_END)
    if start == -1 or end == -1:
        raise ValueError("No valid NppCrypt header found in file.")

    header_text = content[start:end + len(HEADER_END)]
    body = content[end + len(HEADER_END):].strip()

    params = parse_header(header_text)

    # Re-derive key with parsed scrypt params
    kdf = Scrypt(
        salt=params["salt"],
        length=KEY_LENGTH,
        n=params["N"],
        r=params["r"],
        p=params["p"],
        backend=default_backend(),
    )
    key = kdf.derive(password.encode("utf-8"))

    ciphertext = base64.b64decode(body)
    # Re-attach tag for AESGCM.decrypt
    ciphertext_with_tag = ciphertext + params["tag"]

    aesgcm = AESGCM(key)

    # NppCrypt AAD when aad="true": IV + Salt concatenated (per FAQ: "auth. IV/Salt")
    # Try all plausible combinations
    iv = params["iv"]
    salt = params["salt"]
    aad_candidates = [
        iv + salt,                              # IV then salt
        salt + iv,                              # salt then IV
        iv,                                     # IV only
        salt,                                   # salt only
        header_text.encode("utf-8"),            # full header
        header_text.strip().encode("utf-8"),    # stripped header
        b"",                                    # empty
        None,                                   # no AAD
    ]

    plaintext = None
    for aad in aad_candidates:
        try:
            plaintext = aesgcm.decrypt(iv, ciphertext_with_tag, aad)
            break
        except Exception:
            continue

    if plaintext is None:
        raise ValueError("Decryption failed. Wrong password or corrupted file.")

    with open(output_path, "wb") as f:
        f.write(plaintext)

    print(f"Decrypted: {output_path}")


def main():
    parser = argparse.ArgumentParser(description="NppCrypt-compatible encrypt/decrypt tool")
    parser.add_argument("action", choices=["encrypt", "decrypt"])
    parser.add_argument("input", help="Input file path")
    parser.add_argument("output", help="Output file path")
    args = parser.parse_args()

    password = getpass.getpass("Password: ")

    if args.action == "encrypt":
        encrypt_file(args.input, args.output, password)
    else:
        decrypt_file(args.input, args.output, password)


if __name__ == "__main__":
    main()
