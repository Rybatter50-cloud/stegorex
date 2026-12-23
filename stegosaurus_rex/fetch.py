"""Remote scan targets: fetch http/https/file URLs to local files.

The pipeline treats every target as a local file (hash before/after, private
workdir copy), so a URL target only needs a bounded fetch step in front; the
analysis itself is unchanged.  Fetch failures surface as operational errors
(exit 4), never as crashes or silent CLEAN verdicts.
"""
import os
import tempfile
import urllib.error
import urllib.parse
import urllib.request

MAX_REDIRECTS = 5
_USER_AGENT = "stegorex"


def is_url(target) -> bool:
    """True for http/https/file URLs (not ordinary paths)."""
    if not isinstance(target, str) or not target:
        return False
    try:
        scheme = urllib.parse.urlsplit(target).scheme.lower()
    except ValueError:
        return False
    return scheme in ("http", "https", "file")


def display_name(target: str) -> str:
    """Filename hint for a target: basename of a URL path, or of a path."""
    if is_url(target):
        return os.path.basename(urllib.parse.urlsplit(target).path) or "downloaded-target"
    return os.path.basename(target)


class _CappedRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Follow redirects but cap them (urlopen's default handler is uncapped)."""

    def __init__(self, limit: int = MAX_REDIRECTS):
        self.limit = limit

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        n = getattr(req, "_stegorex_redirects", 0)
        if n >= self.limit:
            raise urllib.error.URLError(f"too many redirects (> {self.limit})")
        req._stegorex_redirects = n + 1
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_OPENER = urllib.request.build_opener(_CappedRedirectHandler())


def resolve(target: str, timeout: float):
    """Resolve a URL target to a local file.

    http/https: stream-download to a private (0600) temp file; the caller
    must delete it when done (meta["temp"] is True).
    file://:     resolve straight to the local path (no copy).

    Returns (local_path, meta) with source_url, http_status, downloaded
    bytes, and temp flag.  Raises URLError/HTTPError/OSError on failure.
    """
    parts = urllib.parse.urlsplit(target)
    meta = {"source_url": target, "http_status": None, "bytes": 0, "temp": False}
    if parts.scheme == "file":
        local = urllib.request.url2pathname(parts.path)
        meta["bytes"] = os.path.getsize(local)
        return local, meta
    fd, path = tempfile.mkstemp(prefix="stegorex-url-", suffix=".bin")
    os.close(fd)
    os.chmod(path, 0o600)
    meta["temp"] = True
    req = urllib.request.Request(target, headers={"User-Agent": _USER_AGENT})
    try:
        with _OPENER.open(req, timeout=timeout) as resp:
            meta["http_status"] = getattr(resp, "status", None) or resp.getcode()
            meta["final_url"] = resp.geturl()
            with open(path, "wb") as fh:
                while True:
                    chunk = resp.read(1 << 20)
                    if not chunk:
                        break
                    fh.write(chunk)
                    meta["bytes"] += len(chunk)
    except Exception:
        # never leave a partial download behind
        try:
            os.unlink(path)
        except OSError:
            pass
        raise
    return path, meta