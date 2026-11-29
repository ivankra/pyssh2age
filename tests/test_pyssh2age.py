#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Ivan Krasilnikov (Python port)
# SPDX-FileCopyrightText: 2022 Jörg Thalheim (ssh-to-age)
# SPDX-License-Identifier: MIT
"""Tests for pyssh2age (need ssh-keygen and openssl in PATH).

  python3 tests/test_pyssh2age.py [-v] [-k PATTERN]
  python3 -m unittest discover -s tests

If the `age` command is installed, generated keys are also checked with it.

Optional environment:
  PYSSH2AGE       path to the module under test (default: ../src/pyssh2age.py)
  TEST_ASSETS     test keys (default: ./assets next to this file)
  GO_SSH_TO_AGE   Go ssh-to-age binary -> also compare output with the original
"""
import base64
import contextlib
import importlib.util
import os
import re
import shutil
import signal
import stat
import struct
import subprocess
import sys
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.environ.get("PYSSH2AGE", os.path.join(HERE, os.pardir, "src", "pyssh2age.py"))
ASSETS = os.environ.get("TEST_ASSETS", os.path.join(HERE, "assets"))
GO = os.environ.get("GO_SSH_TO_AGE")
AGE = shutil.which("age")

sys.dont_write_bytecode = True  # don't leave __pycache__ next to the module
spec = importlib.util.spec_from_file_location("pyssh2age", SCRIPT)
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

RECIPIENT_RE = re.compile(r"^age1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{58}$")
IDENTITY_RE = re.compile(r"^AGE-SECRET-KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58}$")


def asset(name):
    return os.path.join(ASSETS, name)


def run(args, prog=None, stdin=b"", env=None, extra_env=None):
    e = dict(os.environ if env is None else env)
    e.pop("SSH_TO_AGE_PASSPHRASE", None)
    e.update(extra_env or {})
    cmd = [prog] if prog else [sys.executable, SCRIPT]
    p = subprocess.run(cmd + args, input=stdin, capture_output=True, env=e)
    return p.returncode, p.stdout.decode(), p.stderr.decode()


def ok(args, **kw):
    code, out, err = run(args, **kw)
    if code != 0:
        raise AssertionError(f"exit {code}: {err}")
    return out


def keygen(path, *args, passphrase="", ktype="ed25519"):
    subprocess.run(["ssh-keygen", "-q", "-t", ktype, "-N", passphrase, "-C", "t",
                    "-f", path, *args], check=True)


class Tmp(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def path(self, name):
        return os.path.join(self.tmp, name)

    def tearDown(self):
        subprocess.run(["rm", "-rf", self.tmp])


# ---------------------------------------------------------------- upstream
class Upstream(Tmp):
    """Port of the original Go tests (upstream cmd/ssh-to-age/main_test.go)."""

    def test_public_key(self):
        out = self.path("out")
        ok(["-i", asset("id_ed25519.pub"), "-o", out])
        self.assertRegex(open(out).read().rstrip("\n"), RECIPIENT_RE)

    def test_ssh_keyscan(self):
        out = self.path("out")
        ok(["-i", asset("keyscan.txt"), "-o", out])
        lines = open(out).read().splitlines()
        self.assertEqual(len(lines), 2)
        for line in lines:
            self.assertRegex(line, RECIPIENT_RE)

    def test_private_key(self):
        out = self.path("out")
        ok(["-private-key", "-i", asset("id_ed25519"), "-o", out])
        self.assertRegex(open(out).read().rstrip("\n"), IDENTITY_RE)

    def test_private_key_with_passphrase(self):
        out = self.path("out")
        ok(["-private-key", "-i", asset("id_ed25519_passphrase"), "-o", out],
           extra_env={"SSH_TO_AGE_PASSPHRASE": "test"})
        self.assertRegex(open(out).read().rstrip("\n"), IDENTITY_RE)

    def test_private_key_with_stdin_passphrase(self):
        out = self.path("out")
        ok(["-private-key", "-stdinpass", "-i", asset("id_ed25519_passphrase"),
            "-o", out], stdin=b"test\n")
        self.assertRegex(open(out).read().rstrip("\n"), IDENTITY_RE)

    def test_stdin_passphrase_requires_file_input(self):
        code, _, err = run(["-private-key", "-stdinpass"])
        self.assertEqual(code, 1)
        self.assertIn("cannot read both private key and passphrase from stdin", err)

    def test_version_flag(self):
        out = self.path("out")
        self.assertEqual(ok(["-version", "-o", out]), m.__version__ + "\n")
        self.assertFalse(os.path.exists(out))

    def test_go_flag_dash_styles(self):
        # Go's flag package accepts -flag and --flag, and -flag=value
        key = asset("id_ed25519")
        want = ok(["-private-key", "-i", key])
        for args in (["--private-key", "--i", key],
                     ["--private-key", "--i=" + key],
                     ["-private-key", "-i=" + key, "--o", "-"],
                     ["--private-key", "--input", key]):
            with self.subTest(args=args):
                self.assertEqual(ok(args), want)
        self.assertEqual(ok(["--version"]), m.__version__ + "\n")
        pub = asset("id_ed25519_passphrase.pub")
        self.assertEqual(ok(["--i", pub, "--o", "-"]), ok(["-i", pub]))


# ---------------------------------------------------------------- units
class Units(unittest.TestCase):
    def test_bech32_bip173_vectors(self):
        self.assertEqual(m._bech32_encode("a", b""), "a12uel5l")
        # data = 5-bit values 0..31 packed into 20 bytes
        v = int("".join(f"{i:05b}" for i in range(32)), 2).to_bytes(20, "big")
        self.assertEqual(m._bech32_encode("abcdef", v),
                         "abcdef1qpzry9x8gf2tvdw0s3jn54khce6mua7lmqqqxw")

    def test_invalid_point_rejected(self):
        # find a y whose x^2 is a non-residue
        for y in range(2, 100):
            yy = y * y % m._P
            x2 = (yy - 1) * pow(m._D * yy + 1, m._P - 2, m._P) % m._P
            if pow(x2, (m._P - 1) // 2, m._P) != 1:
                break
        with self.assertRaises(m.ConvertError):
            m.ed25519_public_to_x25519(y.to_bytes(32, "little"))

    def test_single_key_function_rejects_multiple_lines(self):
        line = open(asset("id_ed25519.pub")).read()
        want = m.ssh_public_key_to_age(line)  # one line, trailing newline is fine
        self.assertTrue(want.startswith("age1"))
        with self.assertRaisesRegex(m.ConvertError, "single line"):
            m.ssh_public_key_to_age(line + line)
        self.assertEqual(m.ssh_public_keys_to_age(line + line), [want, want])

    def test_padding_ge_256_is_clean_error(self):
        S = lambda b: struct.pack(">I", len(b)) + b
        pub = b"\x11" * 32
        priv = (struct.pack(">II", 7, 7) + S(b"ssh-ed25519") + S(pub)
                + S(b"\x22" * 32 + pub) + S(b"c") + bytes((i + 1) & 255 for i in range(300)))
        blob = (b"openssh-key-v1\0" + S(b"none") + S(b"none") + S(b"")
                + struct.pack(">I", 1) + S(S(b"ssh-ed25519") + S(pub)) + S(priv))
        with self.assertRaisesRegex(m.ConvertError, "padding"):
            m._parse_openssh_private(blob)

    def test_pkcs8_short_seed_rejected_even_with_O(self):
        code = (
            "import importlib.util as u;"
            f"s=u.spec_from_file_location('m',{SCRIPT!r});m=u.module_from_spec(s);s.loader.exec_module(m)\n"
            "bad=bytes([0x30,30,2,1,0,0x30,5,6,3,0x2b,0x65,0x70,4,18,4,16])+b'A'*16\n"
            "try: m._parse_pkcs8_private(bad); print('accepted')\n"
            "except m.ConvertError: print('rejected')\n")
        p = subprocess.run([sys.executable, "-B", "-O", "-c", code], capture_output=True, text=True)
        self.assertEqual(p.stdout.strip(), "rejected", p.stderr)


# ---------------------------------------------------------------- behaviour
class Behaviour(Tmp):
    def setUp(self):
        super().setUp()
        self.want_pub = ok(["-i", asset("id_ed25519.pub")])
        self.want_priv = ok(["-private-key", "-i", asset("id_ed25519")])
        self.want_enc = ok(["-private-key", "-i", asset("id_ed25519_passphrase")],
                           extra_env={"SSH_TO_AGE_PASSPHRASE": "test"})
        self.pub = open(asset("id_ed25519.pub")).read().split()
        keygen(self.path("other"))
        self.other = open(self.path("other.pub")).read().split()

    def write(self, name, data, mode=0o600):
        p = self.path(name)
        with open(p, "wb") as f:
            f.write(data if isinstance(data, bytes) else data.encode())
        os.chmod(p, mode)
        return p

    def reencrypt(self, name, passphrase: bytes, cipher=None):
        p = self.write(name, open(asset("id_ed25519"), "rb").read())
        args = ["ssh-keygen", "-q", "-p", "-P", "", "-N", passphrase, "-f", p]
        if cipher:
            args[2:2] = ["-Z", cipher]
        subprocess.run(args, check=True, stdout=subprocess.DEVNULL)
        return p

    # --- public key line formats
    def test_authorized_keys_options(self):
        line = f'command="echo hi",no-pty {self.pub[0]} {self.pub[1]} c\n'
        self.assertEqual(ok([], stdin=line.encode()), self.want_pub)

    def test_known_hosts_marker_and_hashed_host(self):
        lines = (f"@cert-authority *.example.com {self.pub[0]} {self.pub[1]}\n"
                 f"|1|abc=|def= {self.pub[0]} {self.pub[1]}\n"
                 f"host1,host2 {self.pub[0]} {self.pub[1]}\n")
        self.assertEqual(ok([], stdin=lines.encode()), self.want_pub * 3)

    def test_key_embedded_in_quoted_option_is_ignored(self):
        line = (f'command="echo {self.other[0]} {self.other[1]}" '
                f'{self.pub[0]} {self.pub[1]}\n')
        self.assertEqual(ok([], stdin=line.encode()), self.want_pub)

    def test_rsa_embedded_in_quoted_option_does_not_skip_line(self):
        keygen(self.path("rsa"), ktype="rsa")
        rsa = open(self.path("rsa.pub")).read().split()
        line = f'command="/bin/x {rsa[0]} {rsa[1]} y",no-pty {self.pub[0]} {self.pub[1]}\n'
        code, out, err = run([], stdin=line.encode())
        self.assertEqual((code, out, err), (0, self.want_pub, ""))

    def test_key_in_comment_is_ignored(self):
        line = f"{self.pub[0]} {self.pub[1]} comment {self.other[0]} {self.other[1]}\n"
        self.assertEqual(ok([], stdin=line.encode()), self.want_pub)

    def test_crlf_blank_and_comment_lines(self):
        data = f"\r\n# c\r\n   \r\n{self.pub[0]} {self.pub[1]}\r\n"
        self.assertEqual(ok([], stdin=data.encode()), self.want_pub)

    def test_non_ed25519_public_keys_skipped(self):
        for t in ("rsa", "ecdsa"):
            keygen(self.path(t), ktype=t)
        data = (open(self.path("rsa.pub")).read() + open(self.path("ecdsa.pub")).read()
                + " ".join(self.pub) + "\n")
        code, out, err = run([], stdin=data.encode())
        self.assertEqual((code, out), (0, self.want_pub))
        self.assertIn("skipped key: got ssh-rsa key type", err)
        self.assertIn("skipped key: got ecdsa-sha2-nistp256 key type", err)

    def test_garbage_public_key_fails(self):
        code, _, err = run([], stdin=b"ssh-ed25519 not-base64!!\n")
        self.assertEqual(code, 1)
        self.assertIn("no key found", err)

    # --- private keys
    def test_all_ciphers(self):
        for cipher in ("aes256-ctr", "aes128-ctr", "aes192-ctr", "aes128-cbc",
                       "aes256-cbc", "aes128-gcm@openssh.com", "aes256-gcm@openssh.com",
                       "chacha20-poly1305@openssh.com"):
            with self.subTest(cipher=cipher):
                p = self.reencrypt(cipher.replace("@", "_"), "pw", cipher)
                self.assertEqual(ok(["-private-key", "-i", p],
                                    extra_env={"SSH_TO_AGE_PASSPHRASE": "pw"}), self.want_priv)

    def test_awkward_passphrases(self):
        cases = {
            "spaces/quotes": b'p@ss w"rd$ `x` \'y\'',
            "latin-1": b"p\xe4ss",
            "utf-8": "pässwört🔑".encode(),
            "control chars": b"a\x03b\x15c\x7fd\x04e\x1a",
            "long": b"x" * 1000,
        }
        for name, pw in cases.items():
            with self.subTest(name):
                p = self.reencrypt(name.replace("/", "_"), pw)
                self.assertEqual(ok(["-private-key", "-stdinpass", "-i", p],
                                    stdin=pw + b"\n"), self.want_priv)
                env = dict(os.environb)
                env[b"SSH_TO_AGE_PASSPHRASE"] = pw
                p2 = subprocess.run([sys.executable, SCRIPT, "-private-key", "-i", p],
                                    capture_output=True, env=env)
                self.assertEqual(p2.stdout.decode(), self.want_priv, p2.stderr)

    def test_newline_in_passphrase_gives_clear_error(self):
        p = self.reencrypt("nl", b"line1\nline2")
        env = dict(os.environb)
        env[b"SSH_TO_AGE_PASSPHRASE"] = b"line1\nline2"
        r = subprocess.run([sys.executable, SCRIPT, "-private-key", "-i", p],
                           capture_output=True, env=env, timeout=10)
        self.assertEqual(r.returncode, 1)
        self.assertIn(b"line breaks", r.stderr)

    def test_long_passphrase(self):
        # ssh-keygen's read_passphrase() buffer holds 1023 bytes + NUL; longer
        # input is silently truncated, so it must be refused up front.
        for pw, good in ((b"x" * 1023, True), (b"x" * 1024, False)):
            with self.subTest(len=len(pw)):
                p = self.reencrypt(f"long{len(pw)}", pw)
                env = dict(os.environb)
                env[b"SSH_TO_AGE_PASSPHRASE"] = pw
                r = subprocess.run([sys.executable, SCRIPT, "-private-key", "-i", p],
                                   capture_output=True, env=env, timeout=60)
                if good:
                    self.assertEqual(r.stdout.decode(), self.want_priv, r.stderr)
                else:
                    self.assertEqual((r.returncode, r.stdout), (1, b""))
                    self.assertIn(b"1024 bytes or more", r.stderr)

    def test_passphrase_with_plaintext_key_is_error(self):
        p8 = self.path("p8.pem")
        subprocess.run(["openssl", "genpkey", "-algorithm", "ed25519", "-out", p8], check=True)
        for key in (asset("id_ed25519"), p8):
            code, out, err = run(["-private-key", "-i", key],
                                 extra_env={"SSH_TO_AGE_PASSPHRASE": "test"})
            self.assertEqual((code, out), (1, ""))
            self.assertIn("not password protected", err)

    def test_stdinpass_crlf_stripped(self):
        out = ok(["-private-key", "-stdinpass", "-i", asset("id_ed25519_passphrase")],
                 stdin=b"test\r\n")
        self.assertEqual(out, self.want_enc)

    def test_wrong_passphrase(self):
        code, out, err = run(["-private-key", "-i", asset("id_ed25519_passphrase")],
                             extra_env={"SSH_TO_AGE_PASSPHRASE": "nope"})
        self.assertEqual((code, out), (1, ""))
        self.assertIn("incorrect passphrase", err)
        self.assertNotIn("BEGIN OPENSSH", err)  # never leak key material

    def test_missing_passphrase(self):
        code, _, err = run(["-private-key", "-i", asset("id_ed25519_passphrase")])
        self.assertEqual(code, 1)
        self.assertIn("passphrase protected", err)

    def test_missing_ssh_keygen(self):
        code, _, err = run(["-private-key", "-i", asset("id_ed25519_passphrase")],
                           extra_env={"SSH_TO_AGE_PASSPHRASE": "test", "PATH": "/nonexistent"})
        self.assertEqual(code, 1)
        self.assertIn("ssh-keygen not found", err)

    def test_text_around_encrypted_pem(self):
        p = self.write("lead", b"comment line\n" + open(asset("id_ed25519_passphrase"), "rb").read()
                       + b"trailer\n")
        self.assertEqual(ok(["-private-key", "-i", p],
                            extra_env={"SSH_TO_AGE_PASSPHRASE": "test"}), self.want_enc)

    def test_askpass_env_is_ignored(self):
        out = ok(["-private-key", "-i", asset("id_ed25519_passphrase")],
                 extra_env={"SSH_TO_AGE_PASSPHRASE": "test", "SSH_ASKPASS_REQUIRE": "force",
                            "SSH_ASKPASS": "/bin/false", "DISPLAY": ":0"})
        self.assertEqual(out, self.want_enc)

    def test_unusable_runtime_dir(self):
        ro = self.path("ro")
        os.mkdir(ro, 0o555)
        for d in (ro, self.path("missing")):
            out = ok(["-private-key", "-i", asset("id_ed25519_passphrase")],
                     extra_env={"SSH_TO_AGE_PASSPHRASE": "test", "XDG_RUNTIME_DIR": d})
            self.assertEqual(out, self.want_enc)

    def test_no_temp_dirs_left(self):
        rt = self.path("rt")
        os.mkdir(rt, 0o700)
        env = {"SSH_TO_AGE_PASSPHRASE": "test", "XDG_RUNTIME_DIR": rt}
        ok(["-private-key", "-i", asset("id_ed25519_passphrase")], extra_env=env)
        run(["-private-key", "-i", asset("id_ed25519_passphrase")],
            extra_env=dict(env, SSH_TO_AGE_PASSPHRASE="wrong"))
        self.assertEqual(os.listdir(rt), [])

    def test_sigterm_cleans_up(self):
        rt = self.path("rt")
        os.mkdir(rt, 0o700)
        env = dict(os.environ, SSH_TO_AGE_PASSPHRASE="test", XDG_RUNTIME_DIR=rt)
        p = subprocess.Popen([sys.executable, SCRIPT, "-private-key", "-i",
                              asset("id_ed25519_passphrase")], env=env,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        deadline = time.time() + 5
        while not os.listdir(rt) and time.time() < deadline:  # wait for temp dir
            time.sleep(0.001)
        self.assertTrue(os.listdir(rt), "temp dir never appeared")
        p.send_signal(signal.SIGTERM)
        p.wait(5)
        self.assertEqual(os.listdir(rt), [])

    def test_pkcs8(self):
        # Checked against openssl's raw key material: older ssh-keygen (e.g.
        # OpenSSH 9.6) can't read PKCS#8 Ed25519 keys to convert them.
        p8 = self.path("p8.pem")
        subprocess.run(["openssl", "genpkey", "-algorithm", "ed25519", "-out", p8], check=True)
        def der(*args):  # the raw 32-byte key is the tail of the DER encoding
            return subprocess.run(["openssl", "pkey", "-in", p8, "-outform", "DER", *args],
                                  check=True, capture_output=True).stdout[-32:]
        seed, pub = der(), der("-pubout")
        secret = m.ed25519_seed_to_x25519(seed)
        self.assertEqual(ok(["-private-key", "-i", p8]), m.age_identity(secret) + "\n")
        # the seed belongs to the public key that openssl derived from it
        blob = m._ssh_string(b"ssh-ed25519") + m._ssh_string(pub)
        self.assertEqual(m.ssh_public_key_to_age("ssh-ed25519 " + base64.b64encode(blob).decode()),
                         m.age_recipient(m.x25519_public(secret)))

    def test_legacy_encrypted_pem_is_unsupported(self):
        k = self.path("legacy.pem")
        subprocess.run(["openssl", "genrsa", "-traditional", "-aes128", "-passout", "pass:x",
                        "-out", k, "2048"], check=True, stderr=subprocess.DEVNULL)
        self.assertIn("Proc-Type:", open(k).read())
        code, _, err = run(["-private-key", "-i", k])
        self.assertEqual(code, 1)
        self.assertIn("got rsa key type", err)

    def test_encrypted_pkcs8_is_unsupported(self):
        k = self.path("enc.p8")
        subprocess.run(["openssl", "genpkey", "-algorithm", "ed25519", "-aes256",
                        "-pass", "pass:x", "-out", k], check=True)
        code, _, err = run(["-private-key", "-i", k], extra_env={"SSH_TO_AGE_PASSPHRASE": "x"})
        self.assertEqual(code, 1)
        self.assertIn("encrypted PKCS#8 keys are not supported", err)
        self.assertNotIn("key type", err)

    def test_non_ed25519_private_key(self):
        keygen(self.path("rsa"), ktype="rsa")
        code, _, err = run(["-private-key", "-i", self.path("rsa")])
        self.assertEqual(code, 1)
        self.assertIn("got ssh-rsa key type, but only ed25519 keys are supported", err)

    def test_private_from_stdin(self):
        self.assertEqual(ok(["-private-key"], stdin=open(asset("id_ed25519"), "rb").read()),
                         self.want_priv)

    def test_non_ascii_in_pem_is_clean_error(self):
        lines = open(asset("id_ed25519"), "rb").read().split(b"\n")
        lines[2] = lines[2][:10] + b"\xe9" + lines[2][11:]
        p = self.write("bad", b"\n".join(lines))
        code, _, err = run(["-private-key", "-i", p])
        self.assertEqual(code, 1)
        self.assertIn("failed to parse ssh private key", err)
        self.assertNotIn("Traceback", err)

    def test_passphrase_env_not_passed_to_ssh_keygen(self):
        bindir = self.path("bin")
        os.mkdir(bindir)
        dump = self.path("env.txt")
        real = subprocess.run(["sh", "-c", "command -v ssh-keygen"],
                              capture_output=True, text=True).stdout.strip()
        wrapper = os.path.join(bindir, "ssh-keygen")
        with open(wrapper, "w") as f:
            f.write(f"#!/bin/sh\nenv > {dump}\nexec {real} \"$@\"\n")
        os.chmod(wrapper, 0o755)
        out = ok(["-private-key", "-i", asset("id_ed25519_passphrase")],
                 extra_env={"SSH_TO_AGE_PASSPHRASE": "test",
                            "PATH": bindir + os.pathsep + os.environ["PATH"]})
        self.assertEqual(out, self.want_enc)
        env = open(dump).read()
        self.assertIn("PATH=", env)
        self.assertNotIn("SSH_TO_AGE_PASSPHRASE", env)

    def test_slow_kdf_not_limited_by_prompt_timeout(self):
        p = self.write("slow", open(asset("id_ed25519"), "rb").read())
        subprocess.run(["ssh-keygen", "-q", "-p", "-P", "", "-N", "pw", "-a", "400", "-f", p],
                       check=True, stdout=subprocess.DEVNULL)
        old = m._PROMPT_TIMEOUT
        m._PROMPT_TIMEOUT = 1  # KDF takes several seconds; must still succeed
        try:
            start = time.time()
            got = m.ssh_private_key_to_age(open(p, "rb").read(), b"pw")
            self.assertGreater(time.time() - start, 1)
        finally:
            m._PROMPT_TIMEOUT = old
        self.assertEqual(got + "\n", self.want_priv)

    def test_broken_pipe_is_quiet(self):
        data = (" ".join(self.pub) + "\n").encode() * 20000
        r = subprocess.run(f"{sys.executable} {SCRIPT} | head -1", shell=True,
                           input=data, capture_output=True)
        self.assertEqual(r.stdout.decode(), self.want_pub)
        self.assertEqual(r.stderr, b"")

    def _malformed_cases(self):
        """Broken ssh-ed25519 lines: always an error."""
        import base64
        S = lambda b: struct.pack(">I", len(b)) + b
        b64 = lambda b: base64.b64encode(b).decode()
        T = b"ssh-ed25519"
        pk = base64.b64decode(self.pub[1])[len(S(T)):]  # S(32-byte key)
        return {
            "ed25519 type only": "ssh-ed25519 " + b64(S(T)),
            "ed25519 truncated": "ssh-ed25519 " + b64(S(T) + pk[:-5]),
            "ed25519 short key": "ssh-ed25519 " + b64(S(T) + S(b"\x01" * 31)),
            "ed25519 trailing data": "ssh-ed25519 " + b64(S(T) + pk + b"x"),
        }

    def _odd_non_ed25519(self):
        """Non-ed25519 lines that are odd or broken: always just skipped."""
        import base64, random
        S = lambda b: struct.pack(">I", len(b)) + b
        b64 = lambda b: base64.b64encode(b).decode()
        E = b"\x01\x00\x01"
        ctype = b"ssh-ed25519-cert-v01@openssh.com"
        return {
            "rsa type only": "ssh-rsa " + b64(S(b"ssh-rsa")),
            "rsa even exponent": "ssh-rsa " + b64(S(b"ssh-rsa") + S(b"\x02") + S(b"\x00" + b"\xff" * 32)),
            "rsa truncated modulus": "ssh-rsa " + b64(S(b"ssh-rsa") + S(E) + struct.pack(">I", 300) + b"xx"),
            "cert junk": ctype.decode() + " " + b64(S(ctype) + b"junk"),
            "unknown type": "foo-bar " + b64(S(b"foo-bar") + S(b"x")),
            "ml-dsa-44": "ssh-mldsa-44 " + b64(S(b"ssh-mldsa-44") + S(random.randbytes(1312)
                                                                   if hasattr(random, "randbytes")
                                                                   else os.urandom(1312))),
            "ml-dsa cert": "ssh-mldsa-44-cert-v01@golang.org "
                           + b64(S(b"ssh-mldsa-44-cert-v01@golang.org") + S(b"nonce")),
        }

    def _certs(self):
        """Real certificates signed by a throwaway CA, for ed25519 and rsa keys."""
        keygen(self.path("ca"))
        lines = []
        for t in ("ed25519", "rsa"):
            k = self.path("c_" + t)
            keygen(k, ktype=t)
            subprocess.run(["ssh-keygen", "-q", "-s", self.path("ca"), "-I", "id", "-n", "u",
                            k + ".pub"], check=True, stderr=subprocess.DEVNULL)
            lines.append(open(k + "-cert.pub").read().strip())
        # FIDO keys need hardware, but ssh-keygen signs any *public* key
        import base64
        S = lambda b: struct.pack(">I", len(b)) + b
        keygen(self.path("c_ec"), ktype="ecdsa")
        r = m._SSHWireReader(base64.b64decode(open(self.path("c_ec.pub")).read().split()[1]))
        r.string(); curve = r.string(); q = r.string()
        sk = {"sk_ed": S(b"sk-ssh-ed25519@openssh.com") + S(b"\x42" * 32) + S(b"ssh:"),
              "sk_ec": S(b"sk-ecdsa-sha2-nistp256@openssh.com") + S(curve) + S(q) + S(b"ssh:")}
        for name, blob in sk.items():
            k = self.path(name)
            with open(k + ".pub", "w") as f:
                f.write(blob[4:4 + struct.unpack(">I", blob[:4])[0]].decode() + " "
                        + base64.b64encode(blob).decode() + "\n")
            subprocess.run(["ssh-keygen", "-q", "-s", self.path("ca"), "-I", "id", "-n", "u",
                            k + ".pub"], check=True, stderr=subprocess.DEVNULL)
            lines.append(open(k + ".pub").read().strip())        # plain sk key
            lines.append(open(k + "-cert.pub").read().strip())   # sk certificate
        return lines

    def test_malformed_ed25519_keys_are_errors(self):
        for name, line in self._malformed_cases().items():
            with self.subTest(name):
                code, out, err = run([], stdin=(line + "\n").encode())
                self.assertEqual((code, out), (1, ""), err)
                self.assertIn("failed to convert", err)

    def test_non_ed25519_keys_never_block_recipients(self):
        """Every non-ed25519 line -- valid, broken, unknown or brand new --
        is skipped, and the ed25519 key after it is still converted."""
        lines = list(self._odd_non_ed25519().items())
        for t in ("dsa", "ecdsa", "rsa"):
            try:
                keygen(self.path(t), ktype=t)
                lines.append((t, open(self.path(t) + ".pub").read().strip()))
            except subprocess.CalledProcessError:
                pass  # dsa is disabled in newer OpenSSH
        lines += [(c.split()[0], c) for c in self._certs()]
        for name, line in lines:
            with self.subTest(name):
                data = (line + "\n" + " ".join(self.pub) + "\n").encode()
                code, out, err = run([], stdin=data)
                self.assertEqual((code, out), (0, self.want_pub), err)
                self.assertIn("skipped key", err)

    def test_plaintext_key_with_kdf_rejected(self):
        S = lambda b: struct.pack(">I", len(b)) + b
        der = m._pem_decode(open(asset("id_ed25519"), "rb").read())[1]
        r = m._SSHWireReader(der[len(m._OPENSSH_MAGIC):])
        r.string(); r.string(); r.string()
        rest = r.rest()
        for kdf, opts in ((b"bcrypt", S(b"salt") + struct.pack(">I", 16)), (b"none", b"x")):
            bad = m._OPENSSH_MAGIC + S(b"none") + S(kdf) + S(opts) + rest
            with self.assertRaisesRegex(m.ConvertError, "KDF"):
                m._parse_openssh_private(bad)

    def test_tmp_parent_only_trusts_safe_dirs(self):
        import pwd
        old = os.environ.get("XDG_RUNTIME_DIR")
        def pick(mode, owner=None):
            d = tempfile.mkdtemp(dir=self.tmp)
            os.chmod(d, mode)
            if owner is not None:
                os.chown(d, owner, -1)
            os.environ["XDG_RUNTIME_DIR"] = d
            return d, m._tmp_parent()
        try:
            d, got = pick(0o700)
            self.assertEqual(got, d)                    # private, ours: used
            d, got = pick(0o1777)
            self.assertEqual(got, d)                    # sticky, ours: used
            d, got = pick(0o777)
            self.assertNotEqual(got, d)                 # world-writable, not sticky
            d, got = pick(0o770)
            self.assertNotEqual(got, d)                 # group-writable
            if os.geteuid() == 0:
                d, got = pick(0o700, pwd.getpwnam("nobody").pw_uid)
                self.assertNotEqual(got, d)             # someone else's dir
            # symlink to a private dir: accepted, but resolved up front
            private = tempfile.mkdtemp(dir=self.tmp)
            link = os.path.join(self.tmp, "link")
            os.symlink(private, link)
            os.environ["XDG_RUNTIME_DIR"] = link
            self.assertEqual(m._tmp_parent(), os.path.realpath(private))
            # private dir whose *parent* others can write to: rejected
            shared = tempfile.mkdtemp(dir=self.tmp)
            os.chmod(shared, 0o777)
            inner = tempfile.mkdtemp(dir=shared)
            os.environ["XDG_RUNTIME_DIR"] = inner
            self.assertNotEqual(m._tmp_parent(), inner)
            # symlink living in such a dir (swappable by others): rejected
            swappable = os.path.join(shared, "link")
            os.symlink(private, swappable)
            os.environ["XDG_RUNTIME_DIR"] = swappable
            # resolves to `private`, which is fine itself: ok to use the *resolved* path
            self.assertEqual(m._tmp_parent(), os.path.realpath(private))
        finally:
            if old is None:
                os.environ.pop("XDG_RUNTIME_DIR", None)
            else:
                os.environ["XDG_RUNTIME_DIR"] = old

    # --- output file
    def test_private_output_dev_stdout_append(self):
        f = self.write("keys.txt", "line1\nline2\n", 0o600)
        subprocess.run(f"{sys.executable} {SCRIPT} -private-key -i {asset('id_ed25519')} "
                       f"-o /dev/stdout >> {f}", shell=True, check=True)
        self.assertEqual(open(f).read(), "line1\nline2\n" + self.want_priv)
        subprocess.run(f"{sys.executable} {SCRIPT} -private-key -i {asset('id_ed25519')} "
                       f"-o /dev/fd/3 3>> {f}", shell=True, check=True)
        self.assertEqual(open(f).read(), "line1\nline2\n" + self.want_priv * 2)

    def test_private_output_does_not_inherit_owner(self):
        if os.geteuid() != 0:
            self.skipTest("needs root to chown")
        import pwd
        nobody = pwd.getpwnam("nobody")
        f = self.write("owned", "old", 0o644)
        os.chown(f, nobody.pw_uid, nobody.pw_gid)
        ok(["-private-key", "-i", asset("id_ed25519"), "-o", f])
        st = os.stat(f)
        # the old owner must not gain access to the secret
        self.assertEqual((st.st_uid, stat.S_IMODE(st.st_mode)), (os.geteuid(), 0o600))
        self.assertEqual(open(f).read(), self.want_priv)

    def test_private_output_permissions(self):
        new = self.path("new")
        ok(["-private-key", "-i", asset("id_ed25519"), "-o", new])
        self.assertEqual(stat.S_IMODE(os.stat(new).st_mode), 0o600)
        old = "old contents that are longer\n" * 10
        existing = self.write("existing", old, 0o644)
        reader = open(existing)  # someone already holding the file open
        ok(["-private-key", "-i", asset("id_ed25519"), "-o", existing])
        self.assertEqual(stat.S_IMODE(os.stat(existing).st_mode), 0o600)
        self.assertEqual(open(existing).read(), self.want_priv)
        self.assertEqual(reader.read(), old)  # secret never went into the old inode
        reader.close()
        self.assertEqual(sorted(os.listdir(self.tmp)),
                         sorted(["existing", "new", "other", "other.pub"]))  # no temp leftovers

    def test_write_errors_are_clean(self):
        for args in (["-i", asset("id_ed25519.pub"), "-o", "/dev/full"],
                     ["-private-key", "-i", asset("id_ed25519"), "-o", "/dev/full"]):
            with self.subTest(args):
                code, _, err = run(args)
                self.assertEqual(code, 1)
                self.assertIn("failed to write /dev/full", err)
                self.assertNotIn("Traceback", err)
        r = subprocess.run(f"{sys.executable} {SCRIPT} -i {asset('id_ed25519.pub')} > /dev/full",
                           shell=True, capture_output=True, text=True)
        self.assertEqual(r.returncode, 1)
        self.assertNotIn("Traceback", r.stderr)

    def test_private_output_directory_paths_rejected(self):
        f = self.write("existing", "keep\n", 0o600)
        d = self.path("adir")
        os.mkdir(d)
        for out, why in ((f + "/", "Not a directory"), (f + "/.", "Not a directory"),
                         (d + "/", "Is a directory"), (d + "/.", "Is a directory"),
                         (d + "/..", "Is a directory")):
            with self.subTest(out):
                code, _, err = run(["-private-key", "-i", asset("id_ed25519"), "-o", out])
                self.assertEqual(code, 1)
                self.assertIn(why, err)
        self.assertEqual(open(f).read(), "keep\n")
        self.assertEqual(os.listdir(d), [])
        # public-key output already refuses via open()
        code, _, _ = run(["-i", asset("id_ed25519.pub"), "-o", f + "/"])
        self.assertEqual(code, 1)
        self.assertEqual(open(f).read(), "keep\n")

    @unittest.skipUnless(os.path.isdir("/proc/self/fd"), "needs /proc")
    def test_private_output_proc_self_fd(self):
        for out in ("/proc/self/fd/1", "/dev/fd/1", "/dev/stdout"):
            with self.subTest(out):
                r = subprocess.run(f"{sys.executable} {SCRIPT} -private-key -i {asset('id_ed25519')} "
                                   f"-o {out} | cat", shell=True, capture_output=True, text=True)
                self.assertEqual((r.stdout, r.stderr), (self.want_priv, ""))

    def test_private_output_bad_parent_paths(self):
        f = self.write("existing", "keep\n", 0o600)
        for out in ("missing/../existing", "existing/../existing"):
            with self.subTest(out):
                r = subprocess.run([sys.executable, SCRIPT, "-private-key", "-i",
                                    asset("id_ed25519"), "-o", out],
                                   cwd=self.tmp, capture_output=True, text=True)
                self.assertEqual(r.returncode, 1, r.stderr)
                self.assertEqual(open(f).read(), "keep\n")

    def test_private_output_bad_symlink_targets(self):
        f = self.write("existing", "keep\n", 0o600)
        for target in ("missing/../existing", "existing/", "existing/../existing"):
            with self.subTest(target):
                link = self.path("link")
                with contextlib.suppress(FileNotFoundError):
                    os.unlink(link)
                os.symlink(target, link)
                code, _, err = run(["-private-key", "-i", asset("id_ed25519"), "-o", link])
                self.assertEqual(code, 1, err)
                self.assertEqual(open(f).read(), "keep\n")
                self.assertTrue(os.path.islink(link))

    def test_private_output_dangling_symlink_creates_target(self):
        link = self.path("link")
        os.symlink("newfile", link)
        ok(["-private-key", "-i", asset("id_ed25519"), "-o", link])
        self.assertTrue(os.path.islink(link))
        self.assertEqual(open(self.path("newfile")).read(), self.want_priv)

    def test_bad_descriptor_paths(self):
        for out in ("/dev/fd/\u00b2", "/proc/self/fd/2147483648", "/dev/fd/99"):
            with self.subTest(out):
                code, _, err = run(["-private-key", "-i", asset("id_ed25519"), "-o", out])
                self.assertEqual(code, 1)
                self.assertNotIn("Traceback", err)

    def _tty_session(self, args, answer):
        """Run the CLI on a pseudo-terminal; type answer once it prompts."""
        import pty, select
        pid, fd = pty.fork()
        if pid == 0:
            os.environ.pop("SSH_TO_AGE_PASSPHRASE", None)
            os.execv(sys.executable, [sys.executable, "-B", SCRIPT, *args])
        out, sent, deadline = b"", False, time.time() + 15
        while time.time() < deadline:
            if not select.select([fd], [], [], 1)[0]:
                continue
            try:
                chunk = os.read(fd, 4096)
            except OSError:
                break
            if not chunk:
                break
            out += chunk
            if not sent and b"passphrase: " in out:
                os.write(fd, answer)
                sent = True
        _, status = os.waitpid(pid, 0)
        os.close(fd)
        return os.waitstatus_to_exitcode(status), out.decode()

    def test_terminal_prompts_for_encrypted_keys_only(self):
        enc = asset("id_ed25519_passphrase")
        for args in (["-private-key", "-i", enc], ["-private-key", "-stdinpass", "-i", enc]):
            with self.subTest(args):
                code, out = self._tty_session(args, b"test\n")
                self.assertEqual(code, 0, out)
                self.assertIn("Enter passphrase: ", out)
                self.assertEqual(out.split("Enter passphrase: ")[1].split(), [self.want_enc.strip()])
                self.assertNotIn("test", out.split("Enter passphrase: ")[1])  # not echoed
        code, out = self._tty_session(["-private-key", "-i", asset("id_ed25519")], b"")
        self.assertEqual((code, out.split()), (0, [self.want_priv.strip()]))  # no prompt
        code, out = self._tty_session(["-private-key", "-i", enc], b"wrong\n")
        self.assertEqual(code, 1)
        self.assertIn("incorrect passphrase", out)
        code, out = self._tty_session(["-private-key", "-i", enc], b"\x04")  # Ctrl-D
        self.assertEqual(code, 1)
        self.assertIn("passphrase:\r\n", out.replace(" \r\n", "\r\n"))  # own line
        self.assertIn("passphrase protected", out)

    def test_ctrl_c_is_quiet(self):
        p = subprocess.Popen([sys.executable, SCRIPT], stdin=subprocess.PIPE,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        time.sleep(0.5)  # blocked reading stdin
        p.send_signal(signal.SIGINT)
        _, err = p.communicate(timeout=5)
        self.assertEqual((p.returncode, err), (130, b""))

    def test_refuses_to_overwrite_input(self):
        key = self.write("key", open(asset("id_ed25519"), "rb").read())
        pub = self.write("key.pub", open(asset("id_ed25519.pub"), "rb").read())
        os.symlink("key", self.path("key-link"))
        os.link(key, self.path("key-hard"))
        os.symlink("key.pub", self.path("pub-link"))
        before_key, before_pub = open(key, "rb").read(), open(pub, "rb").read()
        cases = [(["-private-key", "-i", key], out) for out in
                 (key, self.path("key-link"), self.path("key-hard"), self.path("./key"))]
        cases += [(["-i", pub], out) for out in (pub, self.path("pub-link"))]
        cases += [(["-i", key], key)]  # public mode on a private key: used to empty it
        for args, out in cases:
            with self.subTest(args=args, out=out):
                code, _, err = run(args + ["-o", out])
                self.assertEqual(code, 1)
                self.assertIn("refusing to overwrite the input", err)
                self.assertEqual(open(key, "rb").read(), before_key)
                self.assertEqual(open(pub, "rb").read(), before_pub)

    def test_refuses_to_overwrite_input_given_on_stdin(self):
        key = self.write("key", open(asset("id_ed25519"), "rb").read())
        os.link(key, self.path("key-hard"))
        before = open(key, "rb").read()
        for args in (["--private-key", "-o", key], ["--private-key", "-o", self.path("key-hard")],
                     ["-o", key]):
            with self.subTest(args):
                with open(key, "rb") as stdin:
                    r = subprocess.run([sys.executable, SCRIPT, *args], stdin=stdin,
                                       capture_output=True, text=True)
                self.assertEqual(r.returncode, 1)
                self.assertIn("refusing to overwrite the input", r.stderr)
                self.assertEqual(open(key, "rb").read(), before)

    def test_symlink_to_dash_is_a_file(self):
        os.symlink("-", self.path("output"))
        r = subprocess.run([sys.executable, SCRIPT, "--private-key", "-i", asset("id_ed25519"),
                            "-o", "output"], cwd=self.tmp, capture_output=True, text=True)
        self.assertEqual((r.returncode, r.stdout), (0, ""), r.stderr)
        self.assertEqual(open(self.path("-")).read(), self.want_priv)
        self.assertTrue(os.path.islink(self.path("output")))

    def test_encrypted_key_with_crlf_line_endings(self):
        crlf = open(asset("id_ed25519_passphrase"), "rb").read().replace(b"\n", b"\r\n")
        k = self.write("crlf", crlf)
        self.assertEqual(ok(["--private-key", "-i", k], extra_env={"SSH_TO_AGE_PASSPHRASE": "test"}),
                         self.want_enc)

    def test_symlink_to_dev_stdout_appends(self):
        log = self.write("log", "line1\n", 0o600)
        os.symlink("/dev/stdout", self.path("out-link"))
        subprocess.run(f"{sys.executable} {SCRIPT} -private-key -i {asset('id_ed25519')} "
                       f"-o {self.path('out-link')} >> {log}", shell=True, check=True)
        self.assertEqual(open(log).read(), "line1\n" + self.want_priv)

    def test_pkcs8_with_algorithm_parameters_rejected(self):
        import base64
        seed = bytes(range(32))
        def pkcs8(alg):
            body = bytes.fromhex("020100") + bytes([0x30, len(alg)]) + alg + bytes([4, 34, 4, 32]) + seed
            der = bytes([0x30, len(body)]) + body
            return ("-----BEGIN PRIVATE KEY-----\n" + base64.b64encode(der).decode()
                    + "\n-----END PRIVATE KEY-----\n")
        oid = bytes.fromhex("06032b6570")
        self.assertTrue(m.ssh_private_key_to_age(pkcs8(oid)).startswith("AGE-SECRET-KEY-1"))
        for extra in (bytes.fromhex("0500"), b"\x04\x00"):   # NULL / junk parameters
            with self.subTest(extra.hex()):
                with self.assertRaises(m.ConvertError) as cm:
                    m.ssh_private_key_to_age(pkcs8(oid + extra))
                self.assertNotIsInstance(cm.exception, m.UnsupportedKeyType)
                self.assertIn("malformed PKCS#8", str(cm.exception))

    def test_private_output_through_symlink(self):
        target = self.write("target", "x", 0o644)
        link = self.path("link")
        os.symlink("target", link)
        ok(["-private-key", "-i", asset("id_ed25519"), "-o", link])
        self.assertTrue(os.path.islink(link))
        self.assertEqual(open(target).read(), self.want_priv)
        self.assertEqual(stat.S_IMODE(os.stat(target).st_mode), 0o600)

    def test_private_output_to_non_regular_file(self):
        fifo = self.path("fifo")
        os.mkfifo(fifo)
        p = subprocess.Popen(["cat", fifo], stdout=subprocess.PIPE, text=True)
        ok(["-private-key", "-i", asset("id_ed25519"), "-o", fifo])
        self.assertEqual(p.communicate(timeout=5)[0], self.want_priv)
        self.assertEqual(ok(["-private-key", "-i", asset("id_ed25519"), "-o", "/dev/stdout"]),
                         self.want_priv)

    def test_private_output_unwritable_dir(self):
        d = self.path("ro")
        os.mkdir(d, 0o555)
        code, _, err = run(["-private-key", "-i", asset("id_ed25519"), "-o", os.path.join(d, "k")])
        if os.geteuid() == 0:
            self.skipTest("root ignores directory permissions")
        self.assertEqual(code, 1)
        self.assertIn("failed to write", err)

    def test_missing_input(self):
        code, _, err = run(["-i", self.path("nope")])
        self.assertEqual(code, 1)
        self.assertIn("error reading", err)

    def test_flag_spellings(self):
        self.assertEqual(ok(["--private-key", "--input", asset("id_ed25519")]), self.want_priv)
        self.assertEqual(ok(["--version"]), ok(["-version"]))
        self.assertEqual(ok([f"-i={asset('id_ed25519.pub')}"]), self.want_pub)
        self.assertEqual(ok(["--private-key", "-i", asset("id_ed25519")]), self.want_priv)


# ---------------------------------------------------------------- library
class Library(Tmp):
    def test_public_api(self):
        self.assertEqual(sorted(m.__all__), sorted([
            "ConvertError", "PassphraseRequired", "UnsupportedKeyType", "ssh_public_key_to_age",
            "ssh_public_keys_to_age", "ssh_private_key_to_age", "ed25519_public_to_x25519",
            "ed25519_seed_to_x25519", "x25519_public", "age_recipient", "age_identity",
            "main", "__version__"]))
        for name in m.__all__:
            self.assertTrue(hasattr(m, name), name)

    def test_rfc7748_vectors(self):
        h = bytes.fromhex
        # section 5.2, first vector: X25519(k, u)
        u = int.from_bytes(h("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c"), "little")
        self.assertEqual(m._x25519(h("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4"), u),
                         h("c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"))
        # section 6.1: Alice's and Bob's public keys
        self.assertEqual(m.x25519_public(h("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")),
                         h("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"))
        self.assertEqual(m.x25519_public(h("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")),
                         h("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"))

    def test_functions_match_cli(self):
        pub_line = open(asset("id_ed25519.pub")).read()
        priv = open(asset("id_ed25519")).read()
        want_pub = ok(["-i", asset("id_ed25519.pub")]).strip()
        want_priv = ok(["-private-key", "-i", asset("id_ed25519")]).strip()
        self.assertEqual(m.ssh_public_key_to_age(pub_line), want_pub)
        self.assertEqual(m.ssh_public_key_to_age(pub_line.encode()), want_pub)
        self.assertEqual(m.ssh_private_key_to_age(priv), want_priv)
        self.assertEqual(m.ssh_private_key_to_age(priv.encode()), want_priv)
        self.assertEqual(m.ssh_private_key_to_age(open(asset("id_ed25519_passphrase")).read(),
                                                  passphrase="test"),
                         ok(["-private-key", "-i", asset("id_ed25519_passphrase")],
                            extra_env={"SSH_TO_AGE_PASSPHRASE": "test"}).strip())
        # identity <-> recipient via the building blocks
        import base64
        pub = base64.b64decode(pub_line.split()[1])[19:]
        self.assertEqual(m.age_recipient(m.ed25519_public_to_x25519(pub)), want_pub)
        seed = m._parse_openssh_private(m._pem_decode(priv.encode())[1])[1]
        self.assertEqual(m.age_identity(m.ed25519_seed_to_x25519(seed)), want_priv)
        self.assertEqual(m.age_recipient(m.x25519_public(m.ed25519_seed_to_x25519(seed))), want_pub)

    def test_passphrase_required(self):
        enc = open(asset("id_ed25519_passphrase")).read()
        for missing in (None, "", b""):
            with self.assertRaises(m.PassphraseRequired) as cm:
                m.ssh_private_key_to_age(enc, missing)
            self.assertIsInstance(cm.exception, m.ConvertError)
        try:  # the intended pattern: ask, then call again
            m.ssh_private_key_to_age(enc)
        except m.PassphraseRequired:
            got = m.ssh_private_key_to_age(enc, "test")
        self.assertTrue(got.startswith("AGE-SECRET-KEY-1"))

    def test_many_keys_and_on_skip(self):
        text = open(asset("keyscan.txt")).read()
        skipped = []
        got = m.ssh_public_keys_to_age(text, on_skip=lambda line, err: skipped.append((line, err)))
        self.assertEqual(got, ok(["-i", asset("keyscan.txt")]).split())
        self.assertEqual(len(skipped), 2)
        self.assertTrue(all(isinstance(e, m.UnsupportedKeyType) for _, e in skipped))
        self.assertEqual(m.ssh_public_keys_to_age(text.encode()), got)  # bytes, no callback
        with self.assertRaises(m.ConvertError):
            m.ssh_public_keys_to_age("ssh-ed25519 AAAA\n")

    def test_errors_and_main(self):
        with self.assertRaises(m.UnsupportedKeyType):
            m.ssh_public_key_to_age("ssh-rsa " + open(asset("keyscan.txt")).read()
                                    .split("ssh-rsa ")[1].split()[0])
        with self.assertRaises(m.ConvertError):
            m.ed25519_seed_to_x25519(b"short")
        with self.assertRaises(m.ConvertError):
            m.age_recipient(b"x" * 31)
        out = self.path("out")
        m.main(["pyssh2age", "-i", asset("id_ed25519.pub"), "-o", out])
        self.assertEqual(open(out).read(), ok(["-i", asset("id_ed25519.pub")]))
        with self.assertRaises(SystemExit) as cm:
            m.main(["pyssh2age", "-i", self.path("missing")])
        self.assertIn("error reading", str(cm.exception.code))

    def test_pkcs8_other_algorithms_are_unsupported(self):
        for name, args in (("ec", ["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"]),
                           ("rsa", ["-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"])):
            with self.subTest(name):
                k = self.path(name + ".pem")
                subprocess.run(["openssl", "genpkey", *args, "-out", k], check=True)
                with self.assertRaises(m.UnsupportedKeyType):
                    m.ssh_private_key_to_age(open(k).read())

    def test_decrypt_with_high_fds(self):
        import resource
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        if hard != resource.RLIM_INFINITY and hard < 1200:
            self.skipTest("fd limit too low")
        resource.setrlimit(resource.RLIMIT_NOFILE, (max(soft, 1200), hard))
        fds = []
        try:
            while not fds or fds[-1] < 1100:
                fds.append(os.dup(0))
            got = m.ssh_private_key_to_age(open(asset("id_ed25519_passphrase")).read(), "test")
        finally:
            for fd in fds:
                os.close(fd)
            resource.setrlimit(resource.RLIMIT_NOFILE, (soft, hard))
        self.assertEqual(got + "\n", ok(["-private-key", "-i", asset("id_ed25519_passphrase")],
                                        extra_env={"SSH_TO_AGE_PASSPHRASE": "test"}))
        self.assertGreater(fds[-1], 1023)

    def test_long_output_filename(self):
        out = self.path("k" * 255)
        m._write_secret(out, "secret\n")
        self.assertEqual(open(out).read(), "secret\n")
        m._write_secret(out, "again\n")  # replacing an existing one, too
        self.assertEqual(open(out).read(), "again\n")

    def test_symlink_appearing_after_resolution_is_not_followed(self):
        victim = self.path("victim")
        with open(victim, "w") as f:
            f.write("precious\n")
        dest = self.path("dest")
        orig = m._open_output_dir
        def racy(path):
            result = orig(path)
            os.symlink(victim, dest)  # swapped in after the lookup
            return result
        m._open_output_dir = racy
        try:
            m._write_secret(dest, "secret\n")
        finally:
            m._open_output_dir = orig
        self.assertEqual(open(victim).read(), "precious\n")
        self.assertFalse(os.path.islink(dest))
        self.assertEqual(open(dest).read(), "secret\n")

    def test_main_broken_fifo_keeps_stdout(self):
        fifo = self.path("fifo")
        os.mkfifo(fifo)
        before = os.fstat(1)
        r = subprocess.Popen(["head", "-c", "0", fifo])  # opens, then closes without reading
        with self.assertRaises(SystemExit) as cm:
            m.main(["pyssh2age", "-i", asset("keyscan.txt"), "-o", fifo])
        self.assertIn("failed to write", str(cm.exception.code))
        r.wait(5)
        after = os.fstat(1)
        self.assertEqual((before.st_dev, before.st_ino), (after.st_dev, after.st_ino))

    def test_inconsistent_private_key_rejected(self):
        der = m._pem_decode(open(asset("id_ed25519"), "rb").read())[1]
        seed = m._parse_openssh_private(der)[1]
        pub = base64_pub = None
        import base64
        pub = base64.b64decode(open(asset("id_ed25519.pub")).read().split()[1])[19:]
        def pem(d):
            b = base64.b64encode(d).decode()
            return ("-----BEGIN OPENSSH PRIVATE KEY-----\n"
                    + "\n".join(b[i:i + 70] for i in range(0, len(b), 70))
                    + "\n-----END OPENSSH PRIVATE KEY-----\n")
        bad_seed = bytearray(der)
        i = der.index(seed)
        bad_seed[i] ^= 1                      # corrupt the seed only
        bad_outer = bytearray(der)
        j = der.index(pub)                    # first copy = outer public key record
        bad_outer[j] ^= 1
        for name, d in (("seed", bad_seed), ("outer pub", bad_outer)):
            with self.subTest(name):
                with self.assertRaisesRegex(m.ConvertError, "does not match"):
                    m.ssh_private_key_to_age(pem(bytes(d)))
                p = self.path("bad_" + name.replace(" ", "_"))
                with open(p, "w") as f:
                    f.write(pem(bytes(d)))
                code, out, err = run(["-private-key", "-i", p])
                self.assertEqual((code, out), (1, ""))
                self.assertIn("does not match", err)


# ---------------------------------------------------------------- Windows-like
class WindowsLike(Tmp):
    """Run the CLI with what Windows lacks taken away: pty/tty/termios,
    SIGHUP, O_DIRECTORY/O_NOFOLLOW and dir_fd support; os.name is "nt"."""
    STUB = (
        "import os, signal, sys, runpy\n"
        "sys.dont_write_bytecode = True\n"
        # import the stdlib first: some modules pick their backend by os.name
        "import argparse, getpass, hashlib, secrets, selectors, shutil, tempfile\n"
        # import the stdlib first: some modules pick their backend by os.name
        "import argparse, getpass, hashlib, secrets, selectors, shutil, tempfile\n"
        "sys.modules['pty'] = sys.modules['tty'] = sys.modules['termios'] = None\n"
        "del signal.SIGHUP, os.O_DIRECTORY, os.O_NOFOLLOW\n"
        "os.supports_dir_fd = set()\n"
        "os.name = 'nt'\n"
        "script = sys.argv[1]\n"
        "sys.argv = sys.argv[1:]\n"
        "runpy.run_path(script, run_name='__main__')\n")

    def win(self, args, **kw):
        return run(["-c", self.STUB, SCRIPT, *args], prog=sys.executable, **kw)

    def test_unencrypted_conversions_work(self):
        want_pub = ok(["-i", asset("id_ed25519.pub")])
        want_priv = ok(["-private-key", "-i", asset("id_ed25519")])
        self.assertEqual(self.win(["-version"])[:2], (0, m.__version__ + "\n"))
        self.assertEqual(self.win(["-i", asset("id_ed25519.pub")])[:2], (0, want_pub))
        self.assertEqual(self.win(["-i", asset("keyscan.txt")])[:2],
                         (0, ok(["-i", asset("keyscan.txt")])))
        self.assertEqual(self.win(["-private-key", "-i", asset("id_ed25519")])[:2], (0, want_priv))
        out = self.path("key.txt")
        for _ in range(2):  # create, then replace
            code, _, err = self.win(["-private-key", "-i", asset("id_ed25519"), "-o", out])
            self.assertEqual(code, 0, err)
            self.assertEqual(open(out, "rb").read(), want_priv.encode())
        self.assertEqual(os.listdir(self.tmp), ["key.txt"])  # no temp leftovers

    def test_encrypted_key_needs_unix(self):
        code, out, err = self.win(["-private-key", "-i", asset("id_ed25519_passphrase")],
                                  extra_env={"SSH_TO_AGE_PASSPHRASE": "test"})
        self.assertEqual((code, out), (1, ""))
        self.assertIn("needs a Unix-like system", err)
        self.assertNotIn("Traceback", err)

    def test_plain_path_fallback_in_process(self):
        """Without dir-fd support (Windows) secrets are written in place,
        like Go, so an existing file keeps its permissions (ACL)."""
        target = self.path("target")
        with open(target, "w") as f:
            f.write("old contents, longer than the secret\n")
        os.chmod(target, 0o640)
        ino = os.stat(target).st_ino
        link = self.path("link")
        os.symlink(target, link)
        old = m._DIR_FD_OK
        m._DIR_FD_OK = False
        try:
            m._write_secret(link, "secret\n")
            m._write_secret(self.path("new"), "fresh\n")
        finally:
            m._DIR_FD_OK = old
        self.assertTrue(os.path.islink(link))
        self.assertEqual(open(target).read(), "secret\n")
        st = os.stat(target)
        self.assertEqual((st.st_ino, stat.S_IMODE(st.st_mode)), (ino, 0o640))
        self.assertEqual(open(self.path("new")).read(), "fresh\n")
        self.assertEqual(sorted(os.listdir(self.tmp)), ["link", "new", "target"])


# ---------------------------------------------------------------- vs Go
@unittest.skipUnless(GO, "GO_SSH_TO_AGE not set")
class DifferentialVsGo(Tmp):
    def same(self, args, **kw):
        py = run(args, **kw)
        go = run(args, prog=GO, **kw)
        self.assertEqual(py[:2], go[:2])  # exit code + stdout
        return py

    def test_fixtures(self):
        self.same(["-i", asset("id_ed25519.pub")])
        self.same(["-i", asset("id_ed25519_passphrase.pub")])
        py = self.same(["-i", asset("keyscan.txt")])
        self.assertEqual(py[2], run(["-i", asset("keyscan.txt")], prog=GO)[2])
        self.same(["-private-key", "-i", asset("id_ed25519")])
        self.same(["-private-key", "-i", asset("id_ed25519_passphrase")],
                  extra_env={"SSH_TO_AGE_PASSPHRASE": "test"})
        self.same(["-private-key", "-stdinpass", "-i", asset("id_ed25519_passphrase")],
                  stdin=b"test\n")
        # plaintext key + passphrase: both refuse
        self.same(["-private-key", "-i", asset("id_ed25519")],
                  extra_env={"SSH_TO_AGE_PASSPHRASE": "test"})
        self.same(["-private-key", "-i", asset("id_ed25519_passphrase")],
                  extra_env={"SSH_TO_AGE_PASSPHRASE": "wrong"})
        self.same(["-private-key", "-i", asset("id_ed25519_passphrase")])

    def test_bad_output_parents_match_go(self):
        f = os.path.join(self.tmp, "existing")
        for out in ("missing/../existing", "existing/../existing"):
            with self.subTest(out):
                results = []
                for prog in (None, GO):
                    with open(f, "w") as fh:
                        fh.write("keep\n")
                    cmd = ([prog] if prog else [sys.executable, SCRIPT]) + [
                        "-private-key", "-i", asset("id_ed25519"), "-o", out]
                    r = subprocess.run(cmd, cwd=self.tmp, capture_output=True)
                    results.append(r.returncode)
                    self.assertEqual(open(f).read(), "keep\n")
                self.assertEqual(results[0], results[1])
                self.assertEqual(results[0], 1)

    def test_symlink_outputs_match_go(self):
        for target in ("missing/../existing", "existing/", "newfile"):
            with self.subTest(target):
                codes = []
                for prog in (None, GO):
                    for n in ("existing", "newfile", "link"):
                        with contextlib.suppress(FileNotFoundError):
                            os.unlink(os.path.join(self.tmp, n))
                    with open(os.path.join(self.tmp, "existing"), "w") as fh:
                        fh.write("keep\n")
                    os.symlink(target, os.path.join(self.tmp, "link"))
                    cmd = ([prog] if prog else [sys.executable, SCRIPT]) + [
                        "-private-key", "-i", asset("id_ed25519"), "-o", "link"]
                    codes.append(subprocess.run(cmd, cwd=self.tmp, capture_output=True).returncode)
                    self.assertEqual(open(os.path.join(self.tmp, "existing")).read(), "keep\n")
                self.assertEqual(codes[0], codes[1])

    def test_malformed_and_cert_keys_match_go(self):
        b = Behaviour("test_malformed_ed25519_keys_are_errors")
        b.tmp = self.tmp
        b.pub = open(asset("id_ed25519.pub")).read().split()
        # malformed ed25519 (error in both) and real certs/sk keys (skipped in both);
        # broken non-ed25519 keys are intentionally more lenient than Go
        cases = list(b._malformed_cases().items()) + [(c.split()[0], c) for c in b._certs()]
        for name, line in cases:
            with self.subTest(name):
                # Go picks authorized_keys parsing only for lines starting with
                # "ssh-" (else known_hosts), so it errors on bare sk-*/ecdsa-*
                # lines; a host prefix makes both use the known_hosts format.
                data = ("host " + line + "\n").encode()
                py, go = run([], stdin=data), run([], stdin=data, prog=GO)
                self.assertEqual((py[0], py[1]), (go[0], go[1]), (py[2], go[2]))

    def test_random_keys(self):
        for i in range(25):
            k = self.path(f"k{i}")
            keygen(k, passphrase="pw" if i % 2 else "")
            self.same(["-i", k + ".pub"])
            self.same(["-private-key", "-i", k], extra_env={"SSH_TO_AGE_PASSPHRASE": "pw"} if i % 2 else None)

    def test_invalid_point(self):
        for y in range(2, 100):
            yy = y * y % m._P
            x2 = (yy - 1) * pow(m._D * yy + 1, m._P - 2, m._P) % m._P
            if pow(x2, (m._P - 1) // 2, m._P) != 1:
                break
        import base64
        S = lambda b: struct.pack(">I", len(b)) + b
        blob = base64.b64encode(S(b"ssh-ed25519") + S(y.to_bytes(32, "little"))).decode()
        py = run([], stdin=f"ssh-ed25519 {blob}\n".encode())
        go = run([], stdin=f"ssh-ed25519 {blob}\n".encode(), prog=GO)
        self.assertEqual((py[0], py[1]), (go[0], go[1]))
        self.assertEqual(py[0], 1)


# ---------------------------------------------------------------- real age
@unittest.skipUnless(AGE, "age is not installed")
class AgeRoundTrip(Tmp):
    def test_identity_decrypts_what_is_encrypted_to_recipient(self):
        keys = [(asset("id_ed25519"), None)]
        for i, cipher in enumerate(["aes256-ctr", "chacha20-poly1305@openssh.com",
                                    "aes256-gcm@openssh.com", None, None]):
            k = self.path(f"k{i}")
            keygen(k, *(["-Z", cipher] if cipher else []), passphrase="pw" if cipher else "")
            keys.append((k, {"SSH_TO_AGE_PASSPHRASE": "pw"} if cipher else None))
        for k, env in keys:
            with self.subTest(k):
                identity = self.path("identity.txt")
                ok(["--private-key", "-i", k, "-o", identity], extra_env=env)
                recipient = ok(["-i", k + ".pub"]).strip()
                secret = os.urandom(64)
                enc = subprocess.run([AGE, "-r", recipient], input=secret,
                                     capture_output=True, check=True).stdout
                dec = subprocess.run([AGE, "-d", "-i", identity], input=enc,
                                     capture_output=True, check=True).stdout
                self.assertEqual(dec, secret)


if __name__ == "__main__":
    unittest.main(verbosity=2)
