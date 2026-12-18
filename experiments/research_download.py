"""Bounded public research downloads. Never executes or imports model code."""

import hashlib
import os
import re
import tempfile
import time
import urllib.parse
import urllib.request
from pathlib import Path

DEFAULT_LIMIT = 256 * 1024 * 1024
CHUNK = 64 * 1024


def _check_url(url):
    parsed = urllib.parse.urlsplit(url)
    host = parsed.hostname or ""
    if (
        parsed.scheme != "https"
        or parsed.username is not None
        or parsed.password is not None
        or parsed.port not in (None, 443)
        or not (host == "huggingface.co" or host.endswith((".huggingface.co", ".hf.co")))
    ):
        raise ValueError("Unapproved research download origin")


class PublicRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        _check_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def artifact_url(repo, revision, filename):
    if not re.fullmatch(r"[0-9a-f]{40}", revision):
        raise ValueError("Immutable lowercase commit SHA required")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*/[A-Za-z0-9][A-Za-z0-9._-]*", repo):
        raise ValueError("Invalid repository name")
    if not all(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", p) for p in filename.split("/")):
        raise ValueError("Invalid artifact path")
    return f"https://huggingface.co/{repo}/resolve/{revision}/{filename}"


def store_stream(response, destination, *, size, sha256, limit=DEFAULT_LIMIT, deadline=None):
    """Validate exact size and trusted digest; publish atomically without overwriting."""
    if type(size) is not int or type(limit) is not int or not 0 < size <= limit <= DEFAULT_LIMIT:
        raise ValueError("Artifact size outside configured hard cap")
    if not re.fullmatch(r"[0-9a-f]{64}", sha256):
        raise ValueError("Expected SHA-256 required")
    if response.headers.get("Content-Encoding", "identity").lower() != "identity":
        raise ValueError("Encoded response unsupported")
    if response.headers.get("Content-Range") is not None:
        raise ValueError("Partial response unsupported")
    declared = response.headers.get("Content-Length")
    if declared is not None and (
        not declared.isascii() or not declared.isdecimal() or int(declared) != size
    ):
        raise ValueError("Content-Length mismatch")
    destination = Path(destination)
    digest = hashlib.sha256()
    count = 0
    temp = None
    try:
        with tempfile.NamedTemporaryFile(
            dir=destination.parent, prefix=".download-", delete=False
        ) as out:
            temp = Path(out.name)
            while True:
                if deadline is not None and time.monotonic() >= deadline:
                    raise TimeoutError("Download deadline exceeded")
                block = response.read(min(CHUNK, size - count + 1))
                if deadline is not None and time.monotonic() >= deadline:
                    raise TimeoutError("Download deadline exceeded")
                if not block:
                    break
                count += len(block)
                if count > size or count > limit:
                    raise ValueError("Download exceeds expected size")
                digest.update(block)
                out.write(block)
            if count != size or digest.hexdigest() != sha256:
                raise ValueError("Artifact size or digest mismatch")
            out.flush()
            os.fsync(out.fileno())
        os.link(temp, destination)
    finally:
        if temp is not None:
            temp.unlink(missing_ok=True)
    return {"bytes": count, "sha256": digest.hexdigest()}


def download(repo, revision, filename, destination, *, size, sha256, limit=DEFAULT_LIMIT):
    """Download pinned public bytes; caller supplies independently obtained metadata."""
    url = artifact_url(repo, revision, filename)
    _check_url(url)
    if type(size) is not int or type(limit) is not int or not 0 < size <= limit <= DEFAULT_LIMIT:
        raise ValueError("Artifact size outside configured hard cap")
    if not re.fullmatch(r"[0-9a-f]{64}", sha256):
        raise ValueError("Expected SHA-256 required")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), PublicRedirect())
    request = urllib.request.Request(url, headers={"Accept-Encoding": "identity"})
    deadline = time.monotonic() + 300
    with opener.open(request, timeout=20) as response:
        _check_url(response.geturl())
        if response.status != 200:
            raise ValueError("Expected complete HTTP 200 response")
        receipt = store_stream(
            response, destination, size=size, sha256=sha256, limit=limit, deadline=deadline
        )
    return dict(receipt, repo=repo, revision=revision, filename=filename)
