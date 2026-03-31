# nppcrypt.py

A command-line tool to encrypt and decrypt files in a format compatible with the [NppCrypt](https://github.com/jeanpaulrichter/nppcrypt) Notepad++ plugin.

Uses AES-256-GCM encryption with scrypt key derivation, matching NppCrypt v1016 format.

## Requirements

Python 3 and the `cryptography` package:

```bash
pip install cryptography
```

## Usage

```bash
python nppcrypt.py encrypt <input> <output>
python nppcrypt.py decrypt <input> <output>
```

You'll be prompted to enter a password — it won't be echoed to the terminal.

### Examples

Encrypt a file:
```bash
python nppcrypt.py encrypt secret.txt secret.txt.enc
```

Decrypt a file:
```bash
python nppcrypt.py decrypt secret.txt.enc secret.txt
```

## Format

Encrypted files contain an XML header followed by base64-encoded ciphertext, matching the NppCrypt file format. This means files encrypted here can be opened directly in Notepad++ with the NppCrypt plugin, and vice versa.

```
<nppcrypt version="1016">
  <encryption cipher="rijndael" key-length="32" mode="gcm" ... />
  <key algorithm="scrypt" ... />
  <iv ... />
  <tag ... />
</nppcrypt>
<base64 ciphertext>
```

## Supported Parameters

| Parameter | Value |
|-----------|-------|
| Cipher | AES-256 (Rijndael) |
| Mode | GCM |
| Encoding | Base64 |
| KDF | scrypt (N=16384, r=8, p=1) |

Only AES-256-GCM with scrypt is supported. Files using other NppCrypt cipher/KDF combinations will raise an error.

## Notes

- The password is never stored or logged
- Decryption automatically reads scrypt parameters from the file header, so files encrypted with different scrypt settings will still decrypt correctly
- If decryption fails, you'll get a clear error rather than garbled output
