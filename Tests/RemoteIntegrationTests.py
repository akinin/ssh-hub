#!/usr/bin/env python3
"""Local FTP/FTPS, WebDAV, VNC, Telnet and RDP fixtures. No user servers or data."""
import base64
import contextlib
from functools import partial
import http.server
import os
import pathlib
import select
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import xml.etree.ElementTree as ET
import zlib


def exact(stream, count, timeout=15):
    result = b""
    deadline = time.monotonic() + timeout
    while len(result) < count:
        left = deadline - time.monotonic()
        fd = stream.fileno()
        if left <= 0 or not select.select([fd], [], [], left)[0]:
            raise TimeoutError("fixture read timeout")
        data = os.read(fd, min(65536, count - len(result)))
        if not data:
            raise EOFError("fixture EOF")
        result += data
    return result


def line(stream):
    result = b""
    while not result.endswith(b"\n"):
        result += exact(stream, 1)
    return result.decode().strip()


def ftp_child(root, certificate=None, key=None):
    from pyftpdlib.authorizers import DummyAuthorizer
    from pyftpdlib.handlers import FTPHandler, TLS_FTPHandler
    from pyftpdlib.servers import FTPServer
    authorizer = DummyAuthorizer()
    authorizer.add_user("fixture", "fixture-secret", root, perm="elradfmwMT")
    handler = type("FixtureHandler", (TLS_FTPHandler if certificate else FTPHandler,), {})
    handler.authorizer = authorizer
    if certificate:
        handler.certfile = certificate
        handler.keyfile = key
        handler.tls_control_required = True
        handler.tls_data_required = True
    server = FTPServer(("127.0.0.1", 0), handler)
    print("PORT", server.socket.getsockname()[1], flush=True)
    server.serve_forever(timeout=0.1)


class DAV(http.server.BaseHTTPRequestHandler):
    root = None

    def log_message(self, *args):
        pass

    def authorized(self):
        if self.headers.get("Authorization") == "Basic " + base64.b64encode(b"fixture:fixture-secret").decode():
            return True
        self.send_response(401)
        self.send_header("WWW-Authenticate", 'Basic realm="fixture"')
        self.send_header("Content-Length", "0")
        self.end_headers()
        return False

    def file(self, path=None):
        path = urllib.parse.unquote(urllib.parse.urlsplit(path or self.path).path)
        if not path.startswith("/dav/"):
            raise ValueError("outside DAV root")
        result = (self.root / path[5:]).resolve()
        if result != self.root and self.root not in result.parents:
            raise ValueError("traversal")
        return result

    def reply(self, code, body=b"", content="application/xml"):
        self.send_response(code)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Content-Type", content)
        self.end_headers()
        self.wfile.write(body)

    def do_PROPFIND(self):
        if not self.authorized():
            return
        length = int(self.headers.get("Content-Length", "0"))
        self.rfile.read(length)
        folder = self.file()
        if not folder.is_dir():
            self.reply(404)
            return
        root = ET.Element("{DAV:}multistatus")
        for item in [folder] + list(folder.iterdir()):
            response = ET.SubElement(root, "{DAV:}response")
            relative = str(item.relative_to(self.root))
            href = "/dav/" + ("" if relative == "." else urllib.parse.quote(relative)) + ("/" if item.is_dir() and relative != "." else "")
            ET.SubElement(response, "{DAV:}href").text = href
            propstat = ET.SubElement(response, "{DAV:}propstat")
            prop = ET.SubElement(propstat, "{DAV:}prop")
            kind = ET.SubElement(prop, "{DAV:}resourcetype")
            if item.is_dir():
                ET.SubElement(kind, "{DAV:}collection")
            ET.SubElement(prop, "{DAV:}getcontentlength").text = str(item.stat().st_size)
            ET.SubElement(propstat, "{DAV:}status").text = "HTTP/1.1 200 OK"
        self.reply(207, ET.tostring(root))

    def do_MKCOL(self):
        if not self.authorized():
            return
        target = self.file()
        if target.exists():
            self.reply(405)
            return
        target.mkdir()
        self.reply(201)

    def do_PUT(self):
        if not self.authorized():
            return
        target = self.file()
        data = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        if target.exists() and self.headers.get("If-None-Match") == "*":
            self.reply(412)
            return
        target.write_bytes(data)
        self.reply(201)

    def do_GET(self):
        if self.authorized():
            self.reply(200, self.file().read_bytes(), "application/octet-stream")

    def do_MOVE(self):
        if not self.authorized():
            return
        source, target = self.file(), self.file(self.headers["Destination"])
        if target.exists() and self.headers.get("Overwrite") == "F":
            self.reply(412)
            return
        source.rename(target)
        self.reply(201)

    def do_DELETE(self):
        if not self.authorized():
            return
        target = self.file()
        target.rmdir() if target.is_dir() else target.unlink()
        self.reply(204)


def run_checked(args, timeout=60):
    result = subprocess.run(args, capture_output=True, timeout=timeout)
    if result.returncode:
        raise AssertionError(result.stdout.decode(errors="replace") + result.stderr.decode(errors="replace"))
    print(result.stdout.decode().strip(), flush=True)


def vnc_request(connection, width, height, incremental):
    expected = struct.pack("!BBHHHH", 3, incremental, 0, 0, width, height)
    actual = exact(connection, 10)
    assert actual == expected, (actual, expected)


def vnc_update(connection, send, width, height, *rectangles):
    # Even on a fragmented screen, wait for the next request before sending
    # the first payload. No wall-clock threshold is needed for this assertion.
    first = rectangles[0]
    send(struct.pack("!BBH", 0, 0, len(rectangles)) + first[:12])
    if struct.unpack_from("!i", first, 8)[0] != -223:
        vnc_request(connection, width, height, incremental=True)
        send(first[12:] + b"".join(rectangles[1:]))
    if struct.unpack_from("!i", rectangles[-1], 8)[0] == -223:
        new_width, new_height = struct.unpack_from("!HH", rectangles[-1], 4)
        vnc_request(connection, new_width, new_height, incremental=False)


def vnc_gradient(x_start=0, width=1920):
    # Raw CPIXEL tiles with a horizontal gradient and 8-row bands.
    tiles = bytearray()
    for top in range(0, 480, 64):
        for left in range(x_start, x_start + width, 64):
            tiles.append(0)
            for y in range(top, min(top + 64, 480), 8):
                row = b"".join(struct.pack("<HB", x, y // 8) for x in range(left, left + 64))
                tiles.extend(row * 8)
    return tiles


def vnc_zrle_updates(connection, send):
    # One stream for the whole RFB connection, including rectangles after DesktopSize.
    compressor = zlib.compressobj()

    def zrle(x, y, width, height, tiles):
        compressed = compressor.compress(tiles) + compressor.flush(zlib.Z_SYNC_FLUSH)
        return struct.pack("!HHHHiI", x, y, width, height, 16, len(compressed)) + compressed

    update = partial(vnc_update, connection, send)

    a, b = bytes([3, 2, 1]), bytes([6, 5, 4])
    c, d = bytes([9, 8, 7]), bytes([12, 11, 10])
    left, right = b"\x00" + a + c, b"\x00" + b + d
    update(2, 2, zrle(0, 0, 1, 2, left), zrle(1, 0, 1, 2, right))

    copy = struct.pack("!HHHHiHH", 0, 0, 1, 1, 1, 1, 1)
    raw = struct.pack("!HHHHi", 1, 0, 1, 1, 0) + bytes([255, 128, 64, 0])
    update(2, 2, copy, raw, zrle(1, 1, 1, 1, b"\x01" + a))

    # An early request for 2x2 is superseded by a full refresh for 65x4.
    # A partial response can arrive before that refresh. Its CopyRect source
    # must still refer to the preserved upper left of the old framebuffer.
    update(2, 2, zrle(0, 0, 1, 2, left), struct.pack("!HHHHi", 0, 0, 65, 4, -223))
    update(65, 4, struct.pack("!HHHHiHH", 64, 3, 1, 1, 1, 1, 1))
    # Four 64-pixel runs and a short edge tile. Each row has a distinct marker.
    runs = b"\x80" + b"".join(color + b"\x3f" for color in (a, c, b, d))
    update(65, 4, zrle(0, 0, 65, 4, runs + right + a + c))

    def move(sx, sy, x, y, w, h):
        return struct.pack("!HHHHiHH", x, y, w, h, 1, sx, sy)

    # Place a marker at the left before overlapping shifts right and left.
    update(65, 4, move(64, 0, 0, 0, 1, 1), move(0, 0, 1, 0, 64, 1), move(1, 1, 0, 1, 64, 1))
    # Scroll the first 64 columns down one row and the final column up one.
    update(65, 4, move(0, 0, 0, 1, 64, 3), move(64, 1, 64, 0, 1, 3))

    # Feed raw CPIXEL tiles through zlib so both wire and expanded data span many reads.
    width, height = 1920, 480
    update(65, 4, struct.pack("!HHHHi", 0, 0, width, height, -223))
    # A zero-rectangle response cannot satisfy the full request after resizing.
    send(b"\0\0\0\0")
    vnc_request(connection, width, height, incremental=False)
    rectangle = zrle(0, 0, width, height, vnc_gradient())
    update(width, height, rectangle)
    print(f"Synthetic {width}x{height} payload: ZRLE {len(rectangle) - 12} bytes, Raw {width * height * 4} bytes")


def vnc_clipboard(connection, text, reply):
    connection.sendall(struct.pack("!B3xI", 3, len(text)) + text)
    assert exact(connection, 8) == struct.pack("!B3xI", 6, len(reply))
    assert exact(connection, len(reply)) == reply


def vnc_benchmark(connection, count, phases):
    # One continuous stream for all phases. Pre-encode the same screen in
    # vertical strips, preserving 64-pixel tile boundaries and total area.
    compressor = zlib.compressobj()
    payloads = []
    for strips in phases:
        width = 1920 // strips
        regions = [(x, vnc_gradient(x, width)) for x in range(0, 1920, width)]
        for index in range(count):
            # A full flush at each cycle boundary makes the second cycle
            # replayable without retaining hundreds of MB or repeating a zlib header.
            if index >= 64:
                payloads.append(payloads[-32])
                continue
            packet = bytearray(struct.pack("!BBH", 0, 0, strips))
            for x, tiles in regions:
                tiles[1] = index % 32
                reset = index % 32 == 31 and x + width == 1920
                compressed = compressor.compress(tiles) + compressor.flush(
                    zlib.Z_FULL_FLUSH if reset else zlib.Z_SYNC_FLUSH)
                packet.extend(struct.pack("!HHHHiI", x, 0, width, 480, 16, len(compressed)))
                packet.extend(compressed)
            payloads.append(packet)

    # Model independent request turnaround and transfer time. Both serial
    # and pipelined clients can finish; only correctness, never FPS, is gated.
    print("Synthetic RFB loopback: 40 ms request turnaround + 45 ms payload delay", flush=True)
    chunks = 10 if len(phases) > 1 else 1
    connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    request_time = time.monotonic()
    for payload in payloads:
        time.sleep(max(0, request_time + 0.040 - time.monotonic()))
        # Send through the first rectangle header, then pace the rest of the
        # frame. Count turnaround from the actual arrival of the next request.
        connection.sendall(payload[:16])
        start = time.monotonic()
        early = False
        offset = 16
        for part in range(1, chunks + 1):
            due = start + 0.045 * part / chunks
            if not early and select.select([connection], [], [], max(0, due - time.monotonic()))[0]:
                vnc_request(connection, 1920, 480, incremental=True)
                request_time = time.monotonic()
                early = True
            time.sleep(max(0, due - time.monotonic()))
            end = len(payload) * part // chunks
            connection.sendall(memoryview(payload)[offset:end])
            offset = end
        if not early:
            vnc_request(connection, 1920, 480, incremental=True)
            request_time = time.monotonic()


def vnc_prefetch_fixture(connection, send, kind):
    connection.settimeout(3)
    if kind == "invalid":
        send(struct.pack("!BBHHHHHi", 0, 0, 1, 0, 0, 513, 0, -131069))
        assert connection.recv(1) == b""
        return
    identity = b"fixture (LibVNCServer 0.9.15)\0" if kind == "lib" else b"fixture\0"
    info = struct.pack("!HHHHi", 0, 0, len(identity), 0, -131069) + identity
    # A standalone identity cannot satisfy the first full update request.
    if kind == "other":
        send(struct.pack("!BBH", 0, 0, 1) + info)
        vnc_request(connection, 64, 64, incremental=False)
    # Stored DEFLATE blocks keep every frame larger than 8 KiB.
    compressor = zlib.compressobj(0)
    for i in range(6):
        if i == 4:
            time.sleep(0.09)
        prefix = info if i == 0 and kind == "lib" else b""
        payload = compressor.compress(b"\0" + bytes([i, 1, 2]) * 4096) + compressor.flush(zlib.Z_SYNC_FLUSH)
        rect = struct.pack("!HHHHi", 0, 0, 64, 64, 16)
        send(struct.pack("!BBH", 0, 0, 2 if prefix else 1) + prefix + rect)
        vnc_request(connection, 64, 64, incremental=True)
        send(struct.pack("!I", len(payload)) + payload)
        if i == 4 and kind == "lib":
            vnc_request(connection, 64, 64, incremental=True)
        if i >= 4:
            # Only one request in the idle gap. On frame six the client switches it off.
            assert not select.select([connection], [], [], 0.13)[0]


def vnc_fixture(listener, errors, zrle=False, oversized_clipboard=False, benchmark_count=0, phases=(1,), prefetch=None):
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, modes
        from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES
        with listener.accept()[0] as connection:
            sent = 0

            def send(payload):
                nonlocal sent
                connection.sendall(payload)
                sent += len(payload)

            send(b"RFB 003.008\n")
            assert exact(connection, 12) == b"RFB 003.008\n"
            send(b"\1\2")
            assert exact(connection, 1) == b"\2"
            challenge = bytes(range(16))
            send(challenge)
            key = bytes(int(f"{b:08b}"[::-1], 2) for b in b"fixture-"[:8])
            cipher = Cipher(TripleDES(key * 3), modes.ECB()).encryptor()
            assert exact(connection, 16) == cipher.update(challenge) + cipher.finalize()
            send(b"\0" * 4)
            assert exact(connection, 1) == b"\1"
            pixel_format = bytes([32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 16, 8, 0, 0, 0, 0])
            width, height = (1920, 480) if benchmark_count else (2, 2)
            if prefetch:
                width = height = 64
            send(struct.pack("!HH", width, height) + pixel_format + struct.pack("!I", 7) + b"fixture")
            assert exact(connection, 20) == b"\0" * 4 + pixel_format
            assert exact(connection, 4) == struct.pack("!BBH", 2, 0, 5)
            assert struct.unpack("!5i", exact(connection, 20)) == (16, 1, 0, -223, -131069)
            vnc_request(connection, width, height, incremental=False)
            if prefetch:
                vnc_prefetch_fixture(connection, send, prefetch)
                return
            if benchmark_count:
                vnc_benchmark(connection, benchmark_count, phases)
                return
            if oversized_clipboard:
                # Reject the length before attempting to read any payload.
                connection.sendall(struct.pack("!B3xI", 3, 1_000_001))
                return
            if zrle:
                # Only framebuffer requests are legal until the client exits view-only mode.
                vnc_zrle_updates(connection, send)
                # Report the exact RFB byte count, including compressed payloads and handshake.
                vnc_clipboard(connection, f"Принято байт\n{sent}".encode(), "Ответ\nс Mac".encode())
                vnc_clipboard(connection, b"Caf\xe9", "Проверка".encode())
                return
            pixels = bytes([3, 2, 1, 0, 6, 5, 4, 0, 9, 8, 7, 0, 12, 11, 10, 0])
            vnc_update(connection, send, 2, 2, struct.pack("!HHHHi", 0, 0, 2, 2, 0) + pixels)
            pointer, keys = False, 0
            while not pointer or keys < 2:
                kind = exact(connection, 1)[0]
                if kind == 5:
                    payload = exact(connection, 5)
                    assert payload == b"\1\0\1\0\1"
                    pointer = True
                elif kind == 4:
                    payload = exact(connection, 7)
                    assert struct.unpack("!I", payload[3:])[0] == 0x01000416
                    keys += 1
                else:
                    raise AssertionError("unexpected VNC input")
            vnc_clipboard(connection, "Café\nété".encode("latin-1"), "Résumé\nmañana".encode("latin-1"))
            # Coalesced empty update and Bell, immediately followed by FIN.
            connection.sendall(b"\0\0\0\0\2")
            connection.shutdown(socket.SHUT_WR)
            vnc_request(connection, 2, 2, incremental=True)
    except Exception as error:
        errors.append(error)


def telnet_fixture(listener, errors):
    try:
        with listener.accept()[0] as connection:
            connection.sendall(b"fixture-output\r\n")
            data = b""
            while not data.endswith(b"\n"):
                data += exact(connection, 1)
    except Exception as error:
        errors.append(error)


def rdp_case(helper, fixture, certificate, key, root, approve, nla=False, wrong_password=False):
    root.mkdir(parents=True, exist_ok=True)
    sam = root / "SAM"
    if nla:
        digest = subprocess.run(["/usr/bin/openssl", "dgst", "-md4"], input="fixture-secret".encode("utf-16le"), check=True, capture_output=True).stdout.decode().strip().split()[-1]
        sam.write_text("fixture:::" + digest + ":\n")
        sam.chmod(0o600)
    server = subprocess.Popen([fixture, str(certificate), str(key)] + ([str(sam)] if nla else []), stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    client = None
    try:
        port = line(server.stdout).split()[1]
        client = subprocess.Popen([helper, "127.0.0.1", port, "fixture", "", "640", "480", str(root)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        secret = b"wrong-fixture" if wrong_password else b"fixture-secret"
        client.stdin.write(struct.pack("!I", len(secret)) + secret)
        client.stdin.flush()
        certificate_seen = False
        frame_count = 0
        while True:
            try:
                kind, size = struct.unpack("!II", exact(client.stdout, 8))
            except EOFError:
                if wrong_password and certificate_seen:
                    client.wait(timeout=5)
                    assert client.returncode != 0
                    print("PASS RDP NLA wrong password rejected", flush=True)
                    return
                raise
            assert size <= 34_000_008
            payload = exact(client.stdout, size)
            if kind == 1:
                frame_count += 1
            if kind == 2:
                certificate_seen = True
                assert b"127.0.0.1" in payload and len(payload) > 30
                client.stdin.write(struct.pack("!I", int(approve)))
                client.stdin.flush()
                if not approve:
                    client.wait(timeout=10)
                    assert client.returncode != 0
                    print("PASS RDP certificate rejection", flush=True)
                    return
            elif kind == 1 and payload[8:11] == b"\x11\x22\x33":
                assert certificate_seen
                assert struct.unpack("!II", payload[:8]) == (640, 480)
                for event in [(1, 0x9000, 12, 34), (2, 0, 0x416, 0), (2, 0x8000, 0x416, 0), (3, 0, 0x1C, 0)]:
                    client.stdin.write(struct.pack("!IIII", *event))
                client.stdin.flush()
                received = ""
                while "MOUSE 36864 12 34" not in received or "UNICODE 0 1046" not in received or "KEY 0 28" not in received:
                    received += line(server.stdout) + "\n"
                print("PASS RDP " + ("NLA/" if nla else "") + "TLS approval/framebuffer/mouse/Unicode/scancode", flush=True)
                return
    except Exception:
        if client and client.poll() is None:
            client.terminate()
        if server.poll() is None:
            server.terminate()
        if client:
            print(client.communicate(timeout=5)[1].decode(errors="replace"), file=sys.stderr)
        out, err = server.communicate(timeout=5)
        print(out.decode(errors="replace") + err.decode(errors="replace"), file=sys.stderr)
        raise
    finally:
        for process in [client, server]:
            if process and process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()


def run_loopback(checks, mode, fixture, *args, timeout=60):
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(15)
        errors = []
        worker = threading.Thread(target=fixture, args=(listener, errors), daemon=True)
        worker.start()
        run_checked([checks, mode, str(listener.getsockname()[1]), *args], timeout=timeout)
        worker.join(timeout=5)
        assert not worker.is_alive() and not errors, errors


def run_vnc_tests(checks):
    run_loopback(checks, "--vnc", vnc_fixture)
    run_loopback(checks, "--vnc-zrle", partial(vnc_fixture, zrle=True))
    run_loopback(checks, "--vnc-oversized-clipboard", partial(vnc_fixture, oversized_clipboard=True))
    for kind in ("lib", "other", "invalid"):
        run_loopback(checks, "--vnc-prefetch", partial(vnc_fixture, prefetch=kind), kind)


def main():
    if len(sys.argv) == 3 and sys.argv[1] in ("--vnc-benchmark", "--vnc-sustained"):
        sustained = sys.argv[1] == "--vnc-sustained"
        count, phases = (512, (1, 30, 1)) if sustained else (25, (1,))
        run_loopback(sys.argv[2], "--vnc-benchmark", partial(vnc_fixture, benchmark_count=count, phases=phases),
                     str(count), *map(str, phases), timeout=300 if sustained else 60)
        return
    if len(sys.argv) == 3 and sys.argv[1] == "--vnc-only":
        run_vnc_tests(sys.argv[2])
        return
    if len(sys.argv) > 1 and sys.argv[1] == "--ftp-child":
        ftp_child(sys.argv[2], *sys.argv[3:])
        return
    checks, rdp, fixture = sys.argv[1:4]
    with tempfile.TemporaryDirectory(prefix="ssh-hub-protocols-") as temporary:
        root = pathlib.Path(temporary)
        certificate, key = root / "cert.pem", root / "key.pem"
        subprocess.run(["/usr/bin/openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(key), "-out", str(certificate), "-days", "1", "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1"], check=True, capture_output=True)
        run_checked([checks])
        for secure in [False, True]:
            folder = root / ("ftps" if secure else "ftp")
            folder.mkdir()
            command = [sys.executable, __file__, "--ftp-child", str(folder)] + ([str(certificate), str(key)] if secure else [])
            server = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
            try:
                port = line(server.stdout).split()[1]
                run_checked([checks, "--files", "ftps" if secure else "ftp", port] + ([str(certificate)] if secure else []))
            finally:
                server.terminate()
                server.wait(timeout=5)
        DAV.root = (root / "dav").resolve()
        DAV.root.mkdir()
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), DAV)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            run_checked([checks, "--files", "webdav", str(server.server_port)])
        finally:
            server.shutdown()
            server.server_close()
        run_vnc_tests(checks)
        run_loopback(checks, "--telnet", telnet_fixture, str(pathlib.Path(rdp).with_name("SSHTelnet")))
        rdp_case(rdp, fixture, certificate, key, root / "rdp-reject", False)
        rdp_case(rdp, fixture, certificate, key, root / "rdp-accept", True)
        rdp_case(rdp, fixture, certificate, key, root / "rdp-nla", True, nla=True)
        rdp_case(rdp, fixture, certificate, key, root / "rdp-wrong", True, nla=True, wrong_password=True)
    print("Remote integration checks passed; only temporary localhost fixtures used.")


if __name__ == "__main__":
    main()
