"""Built-in playback on an owned loopback camera fixture. No external streams."""
import base64
import contextlib
import os
from pathlib import Path
import selectors
import socketserver
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
from urllib.parse import quote

SPS = bytes.fromhex('6742c00ada109a1000000300100000030328f1226a')
PPS = bytes.fromhex('68ce0fc8')
IDR = bytes.fromhex('6588843a118a000222b1c00040a63800085449c9c9d75d75d75d75d75d75e0')
USER, PASSWORD = 'viewer', 'owned@camera:#?%fixture'
AUTH = 'Basic ' + base64.b64encode(f'{USER}:{PASSWORD}'.encode()).decode()


class Camera(socketserver.StreamRequestHandler):
    def handle(self):
        try:
            self.dialogue()
        except (BrokenPipeError, ConnectionResetError, ssl.SSLError):
            pass

    def dialogue(self):
        while line := self.rfile.readline():
            method, url, _ = line.decode().split()
            headers = {}
            while (line := self.rfile.readline()) not in (b'\r\n', b'\n', b''):
                key, value = line.decode().split(':', 1)
                headers[key.lower()] = value.strip()
            response = '200 OK'
            fields, body = {}, b''
            if method == 'OPTIONS':
                fields['Public'] = 'OPTIONS, DESCRIBE, SETUP, PLAY, TEARDOWN'
            elif method == 'DESCRIBE' and self.server.redirect:
                response = '302 Found'
                fields['Location'] = self.server.redirect
            elif method == 'DESCRIBE' and self.server.auth and headers.get('authorization') != AUTH:
                response = '401 Unauthorized'
                fields['WWW-Authenticate'] = 'Basic realm="Owned camera"'
            elif method == 'DESCRIBE':
                fields['Content-Type'] = 'application/sdp'
                fields['Content-Base'] = url + '/'
                body = ('v=0\r\no=- 0 0 IN IP4 127.0.0.1\r\ns=Owned camera fixture\r\n'
                        'c=IN IP4 127.0.0.1\r\nt=0 0\r\na=control:*\r\n'
                        'm=video 0 RTP/AVP 96\r\na=rtpmap:96 H264/90000\r\n'
                        f'a=fmtp:96 packetization-mode=1;sprop-parameter-sets={base64.b64encode(SPS).decode()},{base64.b64encode(PPS).decode()}\r\n'
                        'a=control:trackID=0\r\n').encode()
            elif method == 'SETUP':
                fields.update(Session='owned', Transport='RTP/AVP/TCP;unicast;interleaved=0-1')
            elif method == 'PLAY':
                fields['Session'] = 'owned'
            message = f'RTSP/1.0 {response}\r\nCSeq: {headers["cseq"]}\r\n'
            if body:
                fields['Content-Length'] = str(len(body))
            for key, value in fields.items():
                message += f'{key}: {value}\r\n'
            self.wfile.write(message.encode() + b'\r\n' + body)
            if method == 'PLAY':
                for frame in range(120):
                    for index, nal in enumerate((SPS, PPS, IDR)):
                        packet = struct.pack('!BBHII', 0x80, 96 | (128 if index == 2 else 0),
                                             frame * 3 + index, frame * 3600, 1) + nal
                        self.wfile.write(struct.pack('!BBH', 36, 0, len(packet)) + packet)
                    time.sleep(.025)
                return
            if method == 'TEARDOWN':
                return


@contextlib.contextmanager
def camera(*, auth=False, context=None, redirect=None):
    class Server(socketserver.ThreadingTCPServer):
        daemon_threads = True

        def get_request(self):
            self.connections += 1
            connection, address = super().get_request()
            if context:
                try:
                    connection = context.wrap_socket(connection, server_side=True)
                except ssl.SSLError:
                    connection.close()
                    raise
            return connection, address

    with Server(('127.0.0.1', 0), Camera) as server:
        server.auth, server.redirect, server.connections = auth, redirect, 0
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        try:
            yield server
        finally:
            server.shutdown()
            thread.join()


def certificate(folder, identifier):
    cert, key = folder / f'{identifier}.pem', folder / f'{identifier}.key'
    subprocess.run(['/usr/bin/openssl', 'req', '-new', '-x509', '-newkey', 'rsa:2048', '-days', '1',
                    '-nodes', '-subj', '/CN=camera.test', '-keyout', str(key), '-out', str(cert)],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    return cert, context


def request(server, *, auth=False, wrong=False, leaf=None):
    credentials = f'{USER}:{quote("wrong" if wrong else PASSWORD, safe="")}@' if auth else ''
    scheme = 'rtsps' if leaf else 'rtsp'
    return f'{scheme}://{credentials}127.0.0.1:{server.server_address[1]}/live\n{leaf or ""}\n{"camera.test" if leaf else ""}\n'.encode()


def play(helper, payload):
    with subprocess.Popen([helper], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as process:
        try:
            process.stdin.write(payload)
            process.stdin.close()
            with selectors.DefaultSelector() as selector:
                selector.register(process.stdout, selectors.EVENT_READ)
                data = bytearray()
                deadline = time.monotonic() + 8
                while len(data) < 8 + 64 * 64 * 4:
                    if not selector.select(max(0, deadline - time.monotonic())):
                        raise AssertionError('No decoded frame before deadline')
                    chunk = os.read(process.stdout.fileno(), 8 + 64 * 64 * 4 - len(data))
                    if not chunk:
                        raise AssertionError(f'Playback ended before decoding: {process.wait(timeout=3)}')
                    data.extend(chunk)
                assert struct.unpack_from('!II', data) == (64, 64)
                b, g, r, _ = data[8:12]
                assert r > 140 and r > g * 2 and r > b * 2, (b, g, r)
        finally:
            if process.poll() is None:
                process.terminate()
            process.wait(timeout=4)


def reject(helper, payload, expected):
    result = subprocess.run([helper], input=payload, capture_output=True, timeout=9)
    assert result.returncode == expected and not result.stdout and not result.stderr, result.returncode


def main():
    helper = sys.argv[1]
    with camera() as plain:
        play(helper, request(plain))
    with camera(auth=True) as protected:
        play(helper, request(protected, auth=True))
        reject(helper, request(protected, auth=True, wrong=True), 4)
    with tempfile.TemporaryDirectory() as temporary:
        leaf, tls = certificate(Path(temporary), 'approved')
        other, _ = certificate(Path(temporary), 'changed')
        with camera(auth=True, context=tls) as secure:
            play(helper, request(secure, auth=True, leaf=leaf))
            reject(helper, request(secure, auth=True, leaf=other), 3)
    with camera() as destination:
        redirect = f'rtsp://127.0.0.1:{destination.server_address[1]}/elsewhere'
        with camera(redirect=redirect) as source:
            reject(helper, request(source, auth=True), 3)
        assert not destination.connections, 'Followed an off-origin redirect'
    print('RTSP/RTSPS playback, optional credentials, TLS certificate pin and redirect isolation passed.')


if __name__ == '__main__':
    main()
