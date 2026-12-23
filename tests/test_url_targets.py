"""URL scan targets: http/https/file download, failure paths, report metadata."""
import http.server
import threading

import pytest

from conftest import analyze
from stegosaurus_rex import fetch

PIL = pytest.importorskip("PIL.Image")
from util import build_png, cover_rgb  # noqa: E402

# a real carrier PNG (large enough for the mandatory AI probe battery)
PNG = build_png(cover_rgb(64, 64, seed=7))


class _Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path == "/ok.png":
            self.send_response(200)
            self.send_header("Content-Type", "image/png")
            self.send_header("Content-Length", str(len(PNG)))
            self.end_headers()
            self.wfile.write(PNG)
        elif self.path == "/missing":
            self.send_response(404)
            self.end_headers()
        elif self.path == "/slow":
            import time
            time.sleep(1.0)
            self.send_response(200)
            self.send_header("Content-Length", str(len(PNG)))
            self.end_headers()
            self.wfile.write(PNG)
        elif self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "/ok.png")
            self.end_headers()
        elif self.path == "/loop":
            self.send_response(302)
            self.send_header("Location", "/loop")
            self.end_headers()
        else:
            self.send_response(404)
            self.end_headers()


@pytest.fixture(scope="module")
def server():
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield srv
    srv.shutdown()


def test_is_url():
    assert fetch.is_url("http://example.org/a.bin")
    assert fetch.is_url("https://example.org/a.bin")
    assert fetch.is_url("file:///tmp/a.bin")
    assert not fetch.is_url("/tmp/a.bin")
    assert not fetch.is_url("a.bin")
    assert not fetch.is_url("")


def test_http_target_scans(server):
    url = f"http://127.0.0.1:{server.server_port}/ok.png"
    rep = analyze(url)
    assert rep["input"]["path"] == url
    assert rep["input"]["source_url"] == url
    assert rep["input"]["http_status"] == 200
    assert rep["input"]["downloaded_bytes"] == len(PNG)
    assert rep["verdict"] == "CLEAN"


def test_redirect_followed(server):
    url = f"http://127.0.0.1:{server.server_port}/redirect"
    rep = analyze(url)
    assert rep["verdict"] == "CLEAN"
    assert rep["input"]["http_status"] == 200


def test_redirect_capped(server):
    url = f"http://127.0.0.1:{server.server_port}/loop"
    rep = analyze(url)
    assert rep["exit_code"] == 4
    assert "redirect" in rep["errors"][0]["error"]


def test_404_is_operational_error(server):
    url = f"http://127.0.0.1:{server.server_port}/missing"
    rep = analyze(url)
    assert rep["exit_code"] == 4
    assert rep["verdict"] == "ERROR-INCOMPLETE"
    assert "404" in rep["errors"][0]["error"]


def test_timeout_is_operational_error(server):
    url = f"http://127.0.0.1:{server.server_port}/slow"
    rep = analyze(url, timeout=0.3)
    assert rep["exit_code"] == 4
    assert "download failed" in rep["errors"][0]["error"]


def test_file_url_matches_local(tmp_path):
    f = tmp_path / "carrier.png"
    f.write_bytes(PNG)
    local = analyze(str(f))
    via_url = analyze(f.as_uri())
    assert via_url["input"]["hashes"]["sha256"] == local["input"]["hashes"]["sha256"]
    assert via_url["verdict"] == local["verdict"]


def test_temp_download_cleaned_up(server, tmp_path, monkeypatch):
    # the private temp download must not survive the scan
    created = []
    real_mkstemp = fetch.tempfile.mkstemp

    def spy(*a, **kw):
        fd, path = real_mkstemp(*a, **kw)
        created.append(path)
        return fd, path

    monkeypatch.setattr(fetch.tempfile, "mkstemp", spy)
    url = f"http://127.0.0.1:{server.server_port}/ok.png"
    analyze(url)
    assert created and all(not os_path_exists(p) for p in created)


def os_path_exists(p):
    import os
    return os.path.exists(p)