#!/usr/bin/env python3
# -*- coding: utf-8 -*-
r"""
A98 (MUZO Cobblestone / Linkplay) encrypted API client -- HTTPS 443 + mutual TLS (mTLS)

Background (see a98_local.py):
    When securemode=1, the device serves HTTPS on port 443 via stunnel and verifies
    client certificates:
        /system/workdir/bin/stunnel  +  /system/workdir/misc/stunnel.{conf,pem,ca}.bin
    So plaintext http://IP/httpapi.asp?command=... does not work; you must use TLS
    with a client certificate.
    Certs/keys live in the certs/ directory (certificate_new.* is current,
    certificate_old.* is the old one; the p12 password is Link2018qpwo, but this
    script reads the PEM .crt/.key directly, so p12 is not needed).

Usage:
    python a98_api.py getStatusEx
    python a98_api.py adb_shell_enable:                  # enable USB RNDIS + adbd
    python a98_api.py EnableTelnetd:
    python a98_api.py getsyslog
    python a98_api.py adb telnet status syslog           # aliases
    python a98_api.py --host 10.10.10.254 status         # specify device IP
    python a98_api.py --cert old status                  # use the old certificate
    python a98_api.py --shell                            # interactive mode (one command per line)
    python a98_api.py --raw status                       # also print response headers
    python a98_api.py --http --port 80 status            # plaintext port 80 (when securemode=0)
    python a98_api.py --full getsyslog                   # do not truncate output

Aliases:
    adb     -> adb_shell_enable:      (rootApp: runs factory_mode.sh -> S89usbgadget start -> adbd)
    telnet  -> EnableTelnetd:
    status  -> getStatusEx
    syslog  -> getsyslog
    player  -> getPlayerStatus
    usb     -> amlogic_usbgadget
"""
import argparse
import gzip
import os
import socket
import ssl
import sys
import time
import urllib.parse

DEFAULT_HOST = "192.168.1.147"
DEFAULT_PORT_TLS = 443
DEFAULT_PORT_HTTP = 80
SNI = "www.linkplay.com"

ALIASES = {
    "adb": "adb_shell_enable:",
    "telnet": "EnableTelnetd:",
    "status": "getStatusEx",
    "syslog": "getsyslog",
    "player": "getPlayerStatus",
    "usb": "amlogic_usbgadget",
}

HELP_TEXT = """\
Available commands (type directly, or use an alias):
  adb         -> adb_shell_enable:1  enable USB RNDIS + adbd (then `adb shell` gives root)
  telnet      -> EnableTelnetd:
  status      -> getStatusEx
  player      -> getPlayerStatus
  syslog      -> getsyslog
  usb         -> amlogic_usbgadget
  <any cmd>   sent as-is to /httpapi.asp?command=<cmd>
  exit / quit quit
"""


def log(*a):
    print(*a, flush=True)


def resolve_cmd(name):
    return ALIASES.get(name, name)


class ApiError(Exception):
    pass


def make_ctx(cert, key, cafile=None):
    """Build a TLS context: mutual TLS (client cert), server cert not verified by default."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    if cafile:
        ctx.load_verify_locations(cafile)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_REQUIRED
    else:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    ctx.load_cert_chain(cert, key)
    # Compatible with older devices (older stunnel may only speak TLS1.0/1.1; Python 3.12+ raises DeprecationWarning, ignore it)
    try:
        import warnings
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            ctx.minimum_version = ssl.TLSVersion.TLSv1
    except Exception:
        pass
    return ctx


def _decode_chunked(data):
    out = bytearray()
    i = 0
    while True:
        j = data.find(b"\r\n", i)
        if j < 0:
            break
        line = data[i:j].split(b";", 1)[0].strip()
        try:
            n = int(line, 16)
        except ValueError:
            break
        i = j + 2
        if n == 0:
            break
        out += data[i:i + n]
        i += n + 2
    return bytes(out)


def _split_response(buf):
    head, _, body = buf.partition(b"\r\n\r\n")
    head_s = head.decode("latin1", "replace")
    low = head_s.lower()
    if "transfer-encoding: chunked" in low:
        body = _decode_chunked(body)
    if body[:2] == b"\x1f\x8b":
        try:
            body = gzip.decompress(body)
        except Exception:
            pass
    return head_s, body


def raw_get(host, port, path, ctx=None, timeout=8.0, use_tls=True):
    """Issue a GET and return (response header text, body bytes)."""
    if use_tls:
        sock = socket.create_connection((host, port), timeout=timeout)
        sock = ctx.wrap_socket(sock, server_hostname=SNI)
    else:
        sock = socket.create_connection((host, port), timeout=timeout)
    try:
        req = (
            "GET %s HTTP/1.1\r\n"
            "Host: %s\r\n"
            "User-Agent: a98_api/1.0\r\n"
            "Accept: */*\r\n"
            "Connection: close\r\n"
            "\r\n" % (path, host)
        ).encode("ascii")
        sock.sendall(req)
        chunks = []
        while True:
            c = sock.recv(65536)
            if not c:
                break
            chunks.append(c)
    finally:
        try:
            sock.close()
        except Exception:
            pass
    return _split_response(b"".join(chunks))


def cmd(host, port, name, ctx=None, timeout=8.0, use_tls=True):
    """Send one API command and return (status_line, head, body_text)."""
    path = "/httpapi.asp?command=" + urllib.parse.quote(name, safe=":")
    head, body = raw_get(host, port, path, ctx=ctx, timeout=timeout, use_tls=use_tls)
    lines = head.splitlines()
    status = lines[0] if lines else "?"
    text = body.decode("utf-8", "replace")
    return status, head, text


def send_one(a, name, show_head=False, full=False):
    t0 = time.time()
    try:
        status, head, text = cmd(a.host, a.port, name, ctx=a.ctx,
                                 timeout=a.timeout, use_tls=a.use_tls)
    except ssl.SSLError as e:
        log("[!] TLS failed: %s" % e)
        log("    -> try another cert: --cert old; or use --http when the device has securemode=0")
        return False
    except (socket.timeout, TimeoutError):
        log("[!] Timeout: no response from %s:%d (IP/port/firewall?)" % (a.host, a.port))
        return False
    except OSError as e:
        log("[!] Connection failed: %s" % e)
        return False
    except Exception as e:
        log("[!] Unexpected error: %r" % (e,))
        return False
    dt = (time.time() - t0) * 1000
    log("=== %s  [%s]  %.0fms  len=%d" % (name, status, dt, len(text)))
    if show_head:
        log(head)
    if full or len(text) <= 4000:
        log(text)
    else:
        log(text[:4000] + "\n... (truncated %d bytes, use --full to see all)" % (len(text) - 4000))
    return True


def interactive(a):
    log(HELP_TEXT)
    while True:
        try:
            line = input("a98> ").strip()
        except (EOFError, KeyboardInterrupt):
            log("")
            break
        if not line:
            continue
        if line.lower() in ("exit", "quit", "q"):
            break
        send_one(a, resolve_cmd(line), show_head=a.raw, full=a.full)


def main():
    base = os.path.dirname(os.path.abspath(__file__))
    ap = argparse.ArgumentParser(
        description="A98 encrypted API client (HTTPS 443 mutual TLS, keys in certs/)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=HELP_TEXT,
    )
    ap.add_argument("commands", nargs="*", help="Commands to send (aliases supported; defaults to getStatusEx)")
    ap.add_argument("--host", default=os.environ.get("A98_HOST", DEFAULT_HOST), help="Device IP (default %s)" % DEFAULT_HOST)
    ap.add_argument("--port", type=int, default=0, help="Port (default TLS 443 / 80 with --http)")
    ap.add_argument("--cert", choices=["new", "old"], default="new", help="Which client certificate set to use (default new)")
    ap.add_argument("--certs-dir", default=os.path.join(base, "certs"), help="Certificate directory (default <script dir>/certs)")
    ap.add_argument("--cafile", default="", help="CA file for verifying the server certificate (default: no verification, same as a98_local.py)")
    ap.add_argument("--http", action="store_true", help="Do not use TLS, plaintext HTTP (when securemode=0)")
    ap.add_argument("--shell", action="store_true", help="Interactive mode, send commands line by line")
    ap.add_argument("--timeout", type=float, default=8.0, help="Timeout in seconds (default 8)")
    ap.add_argument("--raw", action="store_true", help="Print response headers")
    ap.add_argument("--full", action="store_true", help="Do not truncate output")
    ap.add_argument("--dry-run", action="store_true", help="Only print the URLs to be sent, do not connect")
    a = ap.parse_args()

    a.use_tls = not a.http
    if a.port == 0:
        a.port = DEFAULT_PORT_HTTP if a.http else DEFAULT_PORT_TLS

    cert = os.path.join(a.certs_dir, "certificate_%s.crt" % a.cert)
    key = os.path.join(a.certs_dir, "certificate_%s.key" % a.cert)
    a.ctx = None
    if a.use_tls:
        if not (os.path.isfile(cert) and os.path.isfile(key)):
            log("[!] Certificate not found: %s / %s" % (cert, key))
            return 2
        try:
            a.ctx = make_ctx(cert, key, a.cafile or None)
        except Exception as e:
            log("[!] Failed to load certificate: %s" % e)
            return 2

    if a.dry_run:
        cmds = a.commands or ["getStatusEx"]
        for c in cmds:
            n = resolve_cmd(c)
            log("%s://%s:%d/httpapi.asp?command=%s" % (
                "https" if a.use_tls else "http", a.host, a.port,
                urllib.parse.quote(n, safe=":")))
        return 0

    if a.shell:
        interactive(a)
        return 0

    cmds = a.commands or ["getStatusEx"]
    ok_all = True
    for c in cmds:
        n = resolve_cmd(c)
        ok_all = send_one(a, n, show_head=a.raw, full=a.full) and ok_all
        if n == ALIASES["adb"] and ok_all:
            log("[i] Sent adb_shell_enable:; the device will run factory_mode.sh to bring up RNDIS+adbd;")
            log("    after connecting USB to the PC: adb devices / adb shell (root)")
    return 0 if ok_all else 1


if __name__ == "__main__":
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
    sys.exit(main() or 0)
