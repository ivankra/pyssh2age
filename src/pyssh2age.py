#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Ivan Krasilnikov (Python port)
# SPDX-FileCopyrightText: 2022 Jörg Thalheim (ssh-to-age)
# SPDX-FileCopyrightText: 2019 Google LLC (bech32)
# SPDX-FileCopyrightText: 2017 Takatoshi Nakagawa (bech32)
# SPDX-License-Identifier: MIT
"""pyssh2age: convert SSH Ed25519 keys to age X25519 keys.

Python port of https://github.com/Mic92/ssh-to-age using only the standard
library and `ssh-keygen` to decrypt passphrase-protected ssh keys.

Usage (pip installs it as `pyssh2age` plus `ssh-to-age` alias):

  cat ~/.ssh/id_ed25519.pub | pyssh2age              # convert your public key
  cat /etc/ssh/ssh_host_ed25519_key.pub | pyssh2age  # convert sshd's public key
  ssh-keyscan host | pyssh2age                       # many keys, non-Ed25519 skipped
  pyssh2age --private-key -i ~/.ssh/id_ed25519       # convert private key

Works as a library too:

  import pyssh2age
  pyssh2age.ssh_public_key_to_age("ssh-ed25519 AAAA... me@host")     # "age1..."
  pyssh2age.ssh_public_keys_to_age(open("authorized_keys").read())   # ["age1...", ...]
  pyssh2age.ssh_private_key_to_age(open("id_ed25519").read(), passphrase="...")

Before converting private keys, read "Security" section in README.md:
the age identity is as powerful as the SSH key, and is written unencrypted.

Needs Python >= 3.9. Decrypting passphrase-protected private keys needs
a Unix-like system with `ssh-keygen`, everything else also works on Windows.

Encrypted keys need bcrypt_pbkdf + AES/ChaCha, which the standard library
lacks, so we run `ssh-keygen -p -N ""` on a copy of the key in a private
0700 temp dir and parse the decrypted result. The passphrase is typed into
ssh-keygen's prompt over a pseudo-terminal, so it never shows up in argv or
the environment. So, unfortunately, the decrypted copy briefly exists
as a file, but `ssh-keygen -p` doesn't lend itself to being used with a pipe.
The copy is removed right away (when run as a command, also on SIGTERM/SIGHUP).
As a library, note that decrypting forks (pty.fork) to run ssh-keygen.
"""

from __future__ import annotations

import argparse
import base64
import contextlib
import errno
import getpass
import hashlib
import os
import secrets
import selectors
import shutil
import signal
import stat
import struct
import sys
import tempfile
import time
from collections.abc import Callable

__version__ = "1.0.0"
__all__ = [
    "ConvertError",
    "PassphraseRequired",
    "UnsupportedKeyType",
    "__version__",
    "age_identity",
    "age_recipient",
    "ed25519_public_to_x25519",
    "ed25519_seed_to_x25519",
    "main",
    "ssh_private_key_to_age",
    "ssh_public_key_to_age",
    "ssh_public_keys_to_age",
    "x25519_public",
]

_ED25519 = "ssh-ed25519"


class ConvertError(Exception):
    """A key could not be converted."""


class PassphraseRequired(ConvertError):
    """The key is passphrase protected, but no passphrase was given."""


class UnsupportedKeyType(ConvertError):
    """The key is not Ed25519."""


def _unsupported(key_type):
    return UnsupportedKeyType(
        f"got {key_type} key type, but only ed25519 keys are supported")


def _to_bytes(x):
    if x is None:
        return b""
    return x.encode() if isinstance(x, str) else bytes(x)


def _check_len(name, data):
    if len(data) != 32:
        raise ConvertError(f"invalid {name} length {len(data)}, want 32")


# --------------------------------------------------------------------------
# bech32 (BIP173), encode only

_BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_BECH32_GEN = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)


def _bech32_polymod(values):
    chk = 1
    for v in values:
        top = chk >> 25
        chk = (chk & 0x1FFFFFF) << 5 ^ v
        for i in range(5):
            if (top >> i) & 1:
                chk ^= _BECH32_GEN[i]
    return chk


def _bech32_encode(hrp, data):
    """Encode bytes with a human-readable prefix. Output is lowercase."""
    hrp = hrp.lower()
    # Regroup 8-bit bytes into 5-bit values (with padding).
    acc = bits = 0
    values = []
    for b in data:
        acc = (acc << 8) | b
        bits += 8
        while bits >= 5:
            bits -= 5
            values.append((acc >> bits) & 31)
    if bits:
        values.append((acc << (5 - bits)) & 31)
    expanded = [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]
    mod = _bech32_polymod(expanded + values + [0] * 6) ^ 1
    checksum = [(mod >> 5 * (5 - i)) & 31 for i in range(6)]
    return hrp + "1" + "".join(_BECH32_CHARSET[v] for v in values + checksum)


def age_recipient(x25519_pub: bytes) -> str:
    """Encode a 32-byte X25519 public key as an age recipient ("age1...")."""
    _check_len("X25519 public key", x25519_pub)
    return _bech32_encode("age", x25519_pub)


def age_identity(x25519_secret: bytes) -> str:
    """Encode a 32-byte X25519 secret as an age identity ("AGE-SECRET-KEY-1...")."""
    _check_len("X25519 secret", x25519_secret)
    return _bech32_encode("AGE-SECRET-KEY-", x25519_secret).upper()


# --------------------------------------------------------------------------
# Ed25519 -> X25519

_P = 2**255 - 19
_D = -121665 * pow(121666, _P - 2, _P) % _P


def ed25519_public_to_x25519(pub: bytes) -> bytes:
    """Return the X25519 (Montgomery) form of a 32-byte Ed25519 public key."""
    _check_len("ed25519 public key", pub)
    # Like filippo.io/edwards25519 SetBytes: non-canonical y is accepted, but
    # the encoding must be a point on the curve (x^2 = (y^2-1)/(d*y^2+1)
    # must have a square root).
    y = (int.from_bytes(pub, "little") & ((1 << 255) - 1)) % _P
    yy = y * y % _P
    x2 = (yy - 1) * pow(_D * yy + 1, _P - 2, _P) % _P
    if x2 != 0 and pow(x2, (_P - 1) // 2, _P) != 1:
        raise ConvertError(
            "cannot convert ed25519 public key to curve25519: "
            "invalid point encoding")
    u = (1 + y) * pow((1 - y) % _P, _P - 2, _P) % _P
    return u.to_bytes(32, "little")


def ed25519_seed_to_x25519(seed: bytes) -> bytes:
    """Return the X25519 secret for a 32-byte Ed25519 seed (private key)."""
    _check_len("ed25519 seed", seed)
    return hashlib.sha512(seed).digest()[:32]


def x25519_public(secret: bytes) -> bytes:
    """Return the X25519 public key for a 32-byte secret (RFC 7748)."""
    _check_len("X25519 secret", secret)
    return _x25519(secret, 9)


def _x25519(scalar, u):
    """RFC 7748 X25519(scalar, u) via the Montgomery ladder. Not constant
    time, which is fine for converting keys locally."""
    k = int.from_bytes(scalar, "little")
    k = (k & ~7 & ((1 << 255) - 1)) | (1 << 254)  # clamp
    x2, z2, x3, z3, swap = 1, 0, u, 1, 0
    for t in range(254, -1, -1):
        bit = (k >> t) & 1
        if swap ^ bit:
            x2, x3, z2, z3 = x3, x2, z3, z2
        swap = bit
        a, b = x2 + z2, x2 - z2
        aa, bb = a * a % _P, b * b % _P
        e = aa - bb
        da, cb = (x3 - z3) * a % _P, (x3 + z3) * b % _P
        x3, z3 = (da + cb) ** 2 % _P, u * (da - cb) ** 2 % _P
        x2, z2 = aa * bb % _P, e * (aa + 121665 * e) % _P
    if swap:
        x2, z2 = x3, z3
    return (x2 * pow(z2, _P - 2, _P) % _P).to_bytes(32, "little")


# --------------------------------------------------------------------------
# SSH wire format

def _ssh_string(b):
    return struct.pack(">I", len(b)) + b


class _SSHWireReader:
    def __init__(self, data):
        self.data = data
        self.pos = 0

    def take(self, n):
        if self.pos + n > len(self.data):
            raise ConvertError("truncated data")
        out = self.data[self.pos:self.pos + n]
        self.pos += n
        return out

    def uint32(self):
        return struct.unpack(">I", self.take(4))[0]

    def string(self):
        return self.take(self.uint32())

    def rest(self):
        out = self.data[self.pos:]
        self.pos = len(self.data)
        return out


# --------------------------------------------------------------------------
# Public keys (authorized_keys, known_hosts, ssh-keyscan output)

def _key_at_start(s):
    """Return (type, blob) if s starts with "<type> <base64-blob>", else None."""
    fields = s.split(None, 2)
    if len(fields) < 2:
        return None
    try:
        blob = base64.b64decode(fields[1], validate=True)
        blob_type = _SSHWireReader(blob).string()
    except (ValueError, ConvertError):
        return None
    return (fields[0], blob) if blob_type == fields[0].encode() else None


def _drop_field(s):
    """Drop the first whitespace-delimited field, honouring "quoted" spans
    (authorized_keys options such as command="a b")."""
    in_quote = escaped = False
    for i, c in enumerate(s):
        if escaped:
            escaped = False
        elif c == "\\":
            escaped = True
        elif c == '"':
            in_quote = not in_quote
        elif c.isspace() and not in_quote:
            return s[i:].lstrip()
    return ""


def ssh_public_key_to_age(line: str | bytes) -> str:
    """Convert one SSH public key line to an age recipient ("age1...").

    Accepted layouts (the key is only looked for at its designated position):
      <type> <blob> [comment]                      plain / authorized_keys
      <options> <type> <blob> [comment]            authorized_keys
      [@marker] <hosts> <type> <blob> [comment]    known_hosts, ssh-keyscan

    Raises UnsupportedKeyType for any key that isn't ssh-ed25519 (RSA, ECDSA,
    FIDO, certificates, ML-DSA, types that don't exist yet, ...) without
    inspecting it further: it can never yield a recipient, so callers should
    be able to skip it. A malformed ssh-ed25519 key raises ConvertError.
    """
    if isinstance(line, bytes):
        line = line.decode("utf-8", "replace")
    line = line.strip()
    if "\n" in line:
        raise ConvertError("failed to parse ssh public key: expected a single line; "
                           "use ssh_public_keys_to_age() for multiple keys")
    rest = _drop_field(line) if line.startswith("@") else line
    found = _key_at_start(rest) or _key_at_start(_drop_field(rest))
    if found is None:
        raise ConvertError("failed to parse ssh public key: no key found")
    key_type, blob = found
    if key_type != _ED25519:
        raise _unsupported(key_type)
    r = _SSHWireReader(blob)
    r.string()  # key type
    try:
        pub = r.string()
    except ConvertError:
        raise ConvertError("failed to parse ssh public key: truncated ssh-ed25519 key") from None
    if r.rest():
        raise ConvertError("failed to parse ssh public key: trailing data")
    return age_recipient(ed25519_public_to_x25519(pub))


def _iter_public_keys(text, on_skip):
    if isinstance(text, bytes):
        text = text.decode("utf-8", "replace")
    for line in text.split("\n"):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        try:
            yield ssh_public_key_to_age(line)
        except UnsupportedKeyType as e:
            if on_skip is not None:
                on_skip(line, e)
        except ConvertError as e:
            raise ConvertError(f"failed to convert '{line}': {e}") from None


def ssh_public_keys_to_age(
        text: str | bytes,
        on_skip: Callable[[str, UnsupportedKeyType], None] | None = None,
) -> list[str]:
    """Convert every key in authorized_keys / known_hosts / ssh-keyscan
    style text (one key per line; blank and # lines ignored) to age
    recipients. Non-ed25519 keys are skipped, reported to on_skip(line, err)
    if given. A malformed line raises ConvertError."""
    return list(_iter_public_keys(text, on_skip))


# --------------------------------------------------------------------------
# Private keys

_OPENSSH_MAGIC = b"openssh-key-v1\0"


def _openssh_pem(der):
    """A clean OpenSSH PEM file for der (LF line endings, no extra text)."""
    b64 = base64.b64encode(der).decode()
    lines = [b64[i:i + 70] for i in range(0, len(b64), 70)]
    return "\n".join(["-----BEGIN OPENSSH PRIVATE KEY-----", *lines,
                      "-----END OPENSSH PRIVATE KEY-----", ""]).encode()


def _pem_decode(data):
    """Return (label, der) for the first PEM block in data."""
    text = data.decode("latin-1")  # lossless; non-ASCII is rejected by b64decode
    start = text.find("-----BEGIN ")
    if start < 0:
        raise ConvertError("failed to parse ssh private key: no key found")
    label_end = text.find("-----", start + 11)
    if label_end < 0:
        raise ConvertError("failed to parse ssh private key: malformed PEM")
    label = text[start + 11:label_end]
    end_marker = f"-----END {label}-----"
    end = text.find(end_marker, label_end)
    if end < 0:
        raise ConvertError("failed to parse ssh private key: malformed PEM")
    # drop legacy "Proc-Type: 4,ENCRYPTED" style headers (RSA/EC/DSA keys only)
    body = "".join("".join(ln.split()) for ln in text[label_end + 5:end].splitlines()
                   if ":" not in ln)
    try:
        return label, base64.b64decode(body, validate=True)
    except ValueError as e:  # binascii.Error, or non-ASCII characters
        raise ConvertError(f"failed to parse ssh private key: {e}") from None


def _parse_openssh_private(der):
    """Parse an ed25519 openssh-key-v1 blob. Returns (cipher, seed), where
    seed is None if the key is encrypted."""
    if not der.startswith(_OPENSSH_MAGIC):
        raise ConvertError("failed to parse ssh private key: invalid openssh key magic")
    r = _SSHWireReader(der[len(_OPENSSH_MAGIC):])
    cipher = r.string().decode("ascii", "replace")
    kdf = r.string()
    kdf_options = r.string()
    if cipher == "none" and (kdf != b"none" or kdf_options):
        raise ConvertError("failed to parse ssh private key: unencrypted key with a KDF")
    if r.uint32() != 1:
        raise ConvertError("failed to parse ssh private key: multi-key files are not supported")
    outer_pub = r.string()
    pub_type = _SSHWireReader(outer_pub).string().decode("ascii", "replace")
    if pub_type != _ED25519:  # checked before needing a passphrase
        raise _unsupported(pub_type)
    if cipher != "none":
        return cipher, None

    priv = _SSHWireReader(r.string())
    if priv.uint32() != priv.uint32():
        raise ConvertError("failed to parse ssh private key: check bytes mismatch")
    key_type = priv.string().decode("ascii", "replace")
    if key_type != _ED25519:
        raise _unsupported(key_type)
    pub = priv.string()
    sk = priv.string()
    priv.string()  # comment
    pad = priv.rest()
    if any(b != i + 1 for i, b in enumerate(pad)):
        raise ConvertError("failed to parse ssh private key: invalid padding")
    if len(sk) != 64 or len(pub) != 32 or sk[32:] != pub:
        raise ConvertError("failed to parse ssh private key: malformed ed25519 key")
    # The seed must actually belong to the stored public keys, or we'd emit
    # an identity that can't decrypt for the key's advertised recipient.
    seed = sk[:32]
    if (outer_pub != _ssh_string(_ED25519.encode()) + _ssh_string(pub)
            or x25519_public(ed25519_seed_to_x25519(seed)) != ed25519_public_to_x25519(pub)):
        raise ConvertError("failed to parse ssh private key: "
                           "private key does not match its public key")
    return cipher, seed


def _malformed_pkcs8():
    return ConvertError("failed to parse ssh private key: malformed PKCS#8 key")


def _der(data, pos, tag):
    """Read the DER element at pos, which must have the given tag.
    Returns (value, next_pos)."""
    if pos + 2 > len(data) or data[pos] != tag:
        raise _malformed_pkcs8()
    length = data[pos + 1]
    pos += 2
    if length & 0x80:
        n = length & 0x7F
        length = int.from_bytes(data[pos:pos + n], "big")
        pos += n
    if pos + length > len(data):
        raise _malformed_pkcs8()
    return data[pos:pos + length], pos + length


_ED25519_OID = b"\x2b\x65\x70"  # 1.3.101.112


def _parse_pkcs8_private(der):
    """Parse an unencrypted PKCS#8 (RFC 8410) Ed25519 key. Returns the seed."""
    body, _ = _der(der, 0, 0x30)         # PrivateKeyInfo
    _, pos = _der(body, 0, 0x02)         # version
    alg, pos = _der(body, pos, 0x30)     # AlgorithmIdentifier
    oid, end = _der(alg, 0, 0x06)
    if oid != _ED25519_OID:  # before parsing the algorithm-specific payload
        raise _unsupported("pkcs8 non-ed25519")
    octets, _ = _der(body, pos, 0x04)    # privateKey
    seed, _ = _der(octets, 0, 0x04)      # CurvePrivateKey
    if end != len(alg) or len(seed) != 32:  # RFC 8410: no algorithm parameters
        raise _malformed_pkcs8()
    return seed


# How long to wait for ssh-keygen's passphrase prompt. There is no limit after
# answering it: key derivation takes ~1s per 100 bcrypt rounds (`-a`).
_PROMPT_TIMEOUT = 30  # seconds


def _safe_parent(d):
    """Return d with symlinks resolved if no other user can redirect or
    replace it or anything we create inside it, else None.

    Every component of the resolved path, from / down, must be owned by us
    or root, and not group/world-writable unless sticky (like /tmp, where
    others can't rename entries they don't own). The resolved path is then
    used for the whole operation, so a symlink can't be swapped later.
    """
    d = os.path.realpath(d)
    if not os.path.isdir(d) or not os.access(d, os.W_OK | os.X_OK):
        return None
    euid = os.geteuid()
    path = d
    while True:
        try:
            st = os.lstat(path)
        except OSError:
            return None
        if (stat.S_ISLNK(st.st_mode) or st.st_uid not in (0, euid)
                or (st.st_mode & 0o022 and not st.st_mode & stat.S_ISVTX)):
            return None
        parent = os.path.dirname(path)
        if parent == path:
            return d
        path = parent


def _tmp_parent():
    """Pick where the temporary key copy goes. Prefers a tmpfs (nothing hits
    the disk), and only uses directories other users can't tamper with."""
    candidates = (os.environ.get("XDG_RUNTIME_DIR"), "/dev/shm", tempfile.gettempdir())
    for d in candidates:
        if d and (safe := _safe_parent(d)):
            return safe
    raise ConvertError("no safe temporary directory (private, or sticky like "
                       "/tmp) found; tried: " + ", ".join(filter(None, candidates)))


def _write_all(fd, data):
    while data:
        data = data[os.write(fd, data):]


def _run_with_tty_passphrase(argv, passphrase):
    """Run argv on a fresh pseudo-terminal and type passphrase at its prompt.

    Returns (wait_status, terminal_output); wait_status is 0 on success. No
    askpass helper is executed and the passphrase never appears in argv or
    the environment. Unix only.
    """
    import pty  # Unix only, so imported only when decrypting
    import tty

    env = {k: v for k, v in os.environb.items()
           if not k.startswith(b"SSH_ASKPASS")  # e.g. SSH_ASKPASS_REQUIRE=force
           and k != b"SSH_TO_AGE_PASSPHRASE"}
    pid, master = pty.fork()
    if pid == 0:  # child: raw tty, so control characters in the passphrase
        try:      # are not interpreted; then exec ssh-keygen
            tty.setraw(0)
            os.execve(argv[0], argv, env)
        finally:
            os._exit(127)

    output = b""
    since_answer = None  # output offset after we typed the passphrase
    # epoll/kqueue: unlike select(), fine with fds >= 1024 in busy processes
    sel = selectors.DefaultSelector()
    try:
        sel.register(master, selectors.EVENT_READ)
        deadline = time.monotonic() + _PROMPT_TIMEOUT
        while True:
            timeout = None if since_answer else max(0, deadline - time.monotonic())
            if not sel.select(timeout):
                raise ConvertError("ssh-keygen did not ask for the passphrase")
            try:
                chunk = os.read(master, 4096)
            except OSError:  # EIO: child closed the terminal
                chunk = b""
            if not chunk:
                break
            output += chunk
            tail = output[since_answer or 0:].rsplit(b"\n", 1)[-1].lower()
            # readpassphrase() flushes pending input *before* printing the
            # prompt, so the answer must only be sent once the prompt is seen.
            if b"passphrase" in tail and tail.rstrip().endswith(b":"):
                if since_answer:
                    raise ConvertError("incorrect passphrase")
                _write_all(master, passphrase + b"\n")
                since_answer = len(output)
    except BaseException:
        with contextlib.suppress(OSError):
            os.kill(pid, signal.SIGKILL)
        raise
    finally:
        sel.close()
        os.close(master)
        _, status = os.waitpid(pid, 0)
    return status, output.decode(errors="replace")


_DECRYPT_A_COPY = "decrypt a copy first: ssh-keygen -p -N '' -f COPY_OF_KEY"
_MAX_TYPED_PASSPHRASE = 1024  # size of ssh-keygen's read_passphrase() buffer


def _decrypt_with_ssh_keygen(pem_block, passphrase):
    """Strip the passphrase from a private copy of the key using ssh-keygen.
    The copy lives in a 0700 temp dir (tmpfs when available) that is removed
    afterwards."""
    if os.name != "posix":
        raise ConvertError("decrypting passphrase-protected keys needs a "
                           f"Unix-like system; {_DECRYPT_A_COPY}")
    if any(c in passphrase for c in b"\r\n\0"):
        raise ConvertError("passphrases containing line breaks or NUL bytes "
                           f"cannot be typed into ssh-keygen; {_DECRYPT_A_COPY}")
    # ssh-keygen reads the passphrase into a 1024-byte buffer and silently
    # truncates longer input, which would then fail as "incorrect passphrase".
    if len(passphrase) >= _MAX_TYPED_PASSPHRASE:
        raise ConvertError(f"passphrases of {_MAX_TYPED_PASSPHRASE} bytes or more "
                           f"cannot be typed into ssh-keygen; {_DECRYPT_A_COPY}")
    ssh_keygen = shutil.which("ssh-keygen")
    if ssh_keygen is None:
        raise ConvertError("ssh-keygen not found in PATH; it is required to "
                           "decrypt passphrase-protected keys")
    try:
        with tempfile.TemporaryDirectory(prefix="ssh-to-age.", dir=_tmp_parent()) as tmp:
            key_path = os.path.join(tmp, "key")
            fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(pem_block)
            status, output = _run_with_tty_passphrase(
                [ssh_keygen, "-p", "-q", "-N", "", "-f", key_path], passphrase)
            if status != 0:
                msg = " ".join(line.strip() for line in output.splitlines()
                               if line.strip() and "passphrase:" not in line)
                raise ConvertError("ssh-keygen failed to decrypt key: "
                                   + msg.replace(key_path, "key"))
            with open(key_path, "rb") as f:
                return f.read()
    except OSError as e:
        raise ConvertError(f"cannot decrypt key with ssh-keygen: {e}") from None


def ssh_private_key_to_age(key: str | bytes,
                           passphrase: str | bytes | None = None) -> str:
    """Convert an SSH Ed25519 private key file's contents (OpenSSH or
    PKCS#8 PEM) to an age identity ("AGE-SECRET-KEY-1...").

    Encrypted OpenSSH keys need the passphrase (and ssh-keygen); like the Go
    version, giving a passphrase for an unencrypted key is an error. Raises
    PassphraseRequired for an encrypted key without passphrase (e.g. ask the
    user and call again), UnsupportedKeyType for non-ed25519 keys, and
    ConvertError otherwise.
    """
    passphrase = _to_bytes(passphrase)
    label, der = _pem_decode(_to_bytes(key))
    if label == "PRIVATE KEY":
        cipher, seed = "none", _parse_pkcs8_private(der)
    elif label == "OPENSSH PRIVATE KEY":
        cipher, seed = _parse_openssh_private(der)  # seed is None if encrypted
    elif label == "ENCRYPTED PRIVATE KEY":  # PKCS#8 EncryptedPrivateKeyInfo
        raise ConvertError("encrypted PKCS#8 keys are not supported; decrypt a "
                           "copy first: openssl pkey -in KEY -out COPY_OF_KEY")
    else:
        raise _unsupported(label.replace(" PRIVATE KEY", "").lower() or label)
    if seed is not None and passphrase:
        raise ConvertError("key is not password protected, but a passphrase was "
                           "supplied (unset SSH_TO_AGE_PASSPHRASE / drop --stdinpass)")
    if seed is None:
        if not passphrase:
            raise PassphraseRequired(f"this private key is passphrase protected ({cipher}); "
                                     "use --stdinpass or SSH_TO_AGE_PASSPHRASE")
        plain = _decrypt_with_ssh_keygen(_openssh_pem(der), passphrase)
        _, seed = _parse_openssh_private(_pem_decode(plain)[1])
        if seed is None:
            raise ConvertError("ssh-keygen did not produce an unencrypted key")
    return age_identity(ed25519_seed_to_x25519(seed))


# --------------------------------------------------------------------------
# CLI (same options as the Go ssh-to-age, which used single-dash long ones)

def _open_output(path):
    """Open the (public key) output file, or stdout for "-". Lines end in
    "\n" like Go's, also on Windows."""
    if path == "-":
        return open(sys.stdout.fileno(), "w", newline="\n", closefd=False)
    return open(path, "w", newline="\n")


# Directory-fd based file operations; missing on Windows, where secrets are
# then written in place like Go does (an existing file keeps its ACL, a new
# one inherits the directory's).
_DIR_FD_OK = (hasattr(os, "O_DIRECTORY") and hasattr(os, "O_NOFOLLOW")
              and {os.open, os.readlink, os.rename} <= os.supports_dir_fd)


def _output_fd(path):
    """The inherited descriptor that path names ("-", /dev/stdout,
    /dev/stderr, /dev/fd/N, /proc/self/fd/N), or None."""
    if path in ("-", "/dev/stdout"):
        return 1
    if path == "/dev/stderr":
        return 2
    for prefix in ("/dev/fd/", "/proc/self/fd/"):
        n = path.removeprefix(prefix)
        if n != path and n.isascii() and n.isdigit() and int(n) < 2**31:
            return int(n)
    return None


def _open_output_dir(path):
    """Follow path like open() would (symlinks in the last component
    included), but with every lookup done by the OS rather than textually
    like realpath(): "missing/../f", "file/../f" and links pointing at such
    paths fail. Returns (fd of the final parent directory, final name, None),
    or (None, None, fd) if a link leads to /dev/stdout, /dev/fd/N etc."""
    for _ in range(40):  # like the kernel's symlink limit
        fd_no = _output_fd(path) if path != "-" else None  # a link to "-" is a file
        if fd_no is not None:
            return None, None, fd_no
        parent, name = os.path.split(path)
        if name in ("", ".", ".."):  # "file/", "dir/.": not a file name
            code = errno.EISDIR if os.path.isdir(path) else errno.ENOTDIR
            raise OSError(code, os.strerror(code))
        dfd = os.open(parent or ".", os.O_RDONLY | os.O_DIRECTORY)
        try:
            link = os.readlink(name, dir_fd=dfd)
        except OSError as e:
            if e.errno in (errno.EINVAL, errno.ENOENT):  # not a symlink / missing
                return dfd, name, None
            os.close(dfd)
            raise
        os.close(dfd)
        path = os.path.join(parent, link)  # absolute link targets replace parent
    raise OSError(errno.ELOOP, os.strerror(errno.ELOOP))


def _write_secret(path, text):
    """Write a secret to path.

    - "-", /dev/stdout, /dev/stderr, /dev/fd/N, /proc/self/fd/N (also when
      reached through a symlink): written to that inherited descriptor, so
      shell redirections (incl. >>) work.
    - Other non-regular files (FIFO, tty, ...): written through directly.
    - Regular files are never written in place: the secret goes into a fresh
      0600 file owned by the current user in the same directory, which then
      atomically replaces the destination. So it never lands in an inode that
      someone may already have open, or that has looser permissions or another
      owner (chown it afterwards if a different owner is wanted). A symlink
      destination is followed and its target replaced. (On Windows, written
      in place instead; see _DIR_FD_OK.)
    """
    data = text.encode()
    try:
        fd_no = _output_fd(path)
        if fd_no is None and not _DIR_FD_OK:
            # Windows: write in place, like Go. A replacement file would get
            # the directory's ACL instead of a (stricter) existing file's.
            with open(path, "wb") as f:
                f.write(data)
            return
        if fd_no is None:
            # Everything below is relative to an fd of the final parent
            # directory: it can't be swapped under us, and neither the check
            # nor the rename follows a symlink that appears in place of the
            # destination in the meantime.
            dfd, name, fd_no = _open_output_dir(path)
        if fd_no is not None:
            _write_all(fd_no, data)
            return
        try:
            # Open without O_CREAT/O_TRUNC (harmless for a regular file) and
            # check what we actually got: FIFOs, ttys etc. are written through.
            try:
                fd = os.open(name, os.O_WRONLY | os.O_NOFOLLOW, dir_fd=dfd)
            except OSError as e:
                # missing, or a symlink now (ELOOP; EMLINK on FreeBSD)
                if e.errno not in (errno.ENOENT, errno.ELOOP, errno.EMLINK):
                    raise
            else:
                with os.fdopen(fd, "wb") as f:
                    if not stat.S_ISREG(os.fstat(fd).st_mode):
                        f.write(data)
                        return
            # short fixed name: a long destination name must still fit
            tmp = f".pyssh2age.{secrets.token_hex(8)}.tmp"
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=dfd)
            try:
                with os.fdopen(fd, "wb") as f:
                    f.write(data)
                    f.flush()
                    os.fsync(fd)
                os.replace(tmp, name, src_dir_fd=dfd, dst_dir_fd=dfd)
            except BaseException:
                with contextlib.suppress(OSError):
                    os.unlink(tmp, dir_fd=dfd)
                raise
        finally:
            os.close(dfd)
    except OSError as e:
        raise ConvertError(f"failed to write {path}: {e.strerror}") from None


def _ask_passphrase():
    """Prompt on the terminal without echo; Enter ends it, Ctrl-D gives none."""
    try:
        return os.fsencode(getpass.getpass("Enter passphrase: "))
    except EOFError:
        print(file=sys.stderr)  # end the prompt line
        return b""


def main(argv: list[str] | None = None) -> None:
    """Run the command line tool; argv is like sys.argv (argv[0] is the
    program name). On failure, exits with an error message (SystemExit)."""
    argv = sys.argv if argv is None else argv
    p = argparse.ArgumentParser(
        prog=os.path.basename(argv[0]) if argv else "pyssh2age",
        description="Convert SSH Ed25519 keys to age keys.",
        allow_abbrev=False)
    def flag(name, *aliases, **kw):  # like Go's flag package: -name or --name
        p.add_argument(f"-{name}", f"--{name}", *aliases, **kw)
    flag("private-key", action="store_true",
         help="convert a private key instead of public keys")
    flag("i", "--input", dest="input", default="-", metavar="PATH",
         help="input path (default: standard input)")
    flag("o", "--output", dest="output", default="-", metavar="PATH",
         help="output path (default: standard output)")
    flag("stdinpass", action="store_true",
         help="read the private key passphrase from standard input")
    flag("version", action="version", version=__version__)
    opts = p.parse_args(argv[1:])

    # SIGTERM/SIGHUP unwind like Ctrl-C, so a decrypted temp copy of the key is removed.
    for name in ("SIGTERM", "SIGHUP"):
        if hasattr(signal, name):
            signal.signal(getattr(signal, name), lambda signum, _: sys.exit(128 + signum))
    try:
        _convert(opts)
    except ConvertError as e:
        sys.exit(f"{argv[0] if argv else p.prog}: {e}")
    except KeyboardInterrupt:
        sys.exit(130)
    except BrokenPipeError:  # stdout reader went away, e.g. `| head`: exit quietly
        sys.exit(1)


def _convert(opts):
    """Do what the parsed command line asks. Raises ConvertError on failure."""
    if opts.private_key and opts.stdinpass and opts.input == "-":
        raise ConvertError("cannot read both private key and passphrase from stdin")
    try:
        if opts.input == "-":
            data, in_st = sys.stdin.buffer.read(), os.fstat(sys.stdin.fileno())
        else:
            with open(opts.input, "rb") as f:
                data, in_st = f.read(), os.fstat(f.fileno())
    except OSError as e:
        raise ConvertError(f"error reading {opts.input}: {e.strerror}") from None
    # Writing over the input would destroy the SSH key: -i key -o key, also
    # through symlinks, hard links, or `< key`.
    if _output_fd(opts.output) is None:
        with contextlib.suppress(OSError):  # e.g. the output doesn't exist yet
            out_st = os.stat(opts.output)
            if (out_st.st_dev, out_st.st_ino) == (in_st.st_dev, in_st.st_ino):
                raise ConvertError(f"refusing to overwrite the input {opts.input}")

    if opts.private_key:
        passphrase = os.fsencode(os.environ.get("SSH_TO_AGE_PASSPHRASE", ""))
        if opts.stdinpass:  # from a pipe, like Go; a terminal is prompted below
            passphrase = b"" if sys.stdin.isatty() else sys.stdin.buffer.read().rstrip(b"\r\n")
        try:
            try:
                key = ssh_private_key_to_age(data, passphrase)
            except PassphraseRequired:
                if not sys.stdin.isatty():
                    raise
                key = ssh_private_key_to_age(data, _ask_passphrase())
        except ConvertError as e:
            # Unlike the Go version, never echo private key material.
            name = "stdin" if opts.input == "-" else opts.input
            raise ConvertError(f"failed to convert '{name}': {e}") from None
        _write_secret(opts.output, key + "\n")
        return

    try:
        with _open_output(opts.output) as out:
            def skipped(_line, err):
                out.flush()  # keep stdout/stderr in input order
                print(f"skipped key: {err}", file=sys.stderr)
            for recipient in _iter_public_keys(data, skipped):
                out.write(recipient + "\n")
    except OSError as e:  # open/write/close, e.g. disk full
        if isinstance(e, BrokenPipeError) and _output_fd(opts.output) == 1:
            raise  # stdout reader went away, e.g. `| head`: quiet, see main()
        raise ConvertError(f"failed to write {opts.output}: {e.strerror}") from None


if __name__ == "__main__":
    main()
