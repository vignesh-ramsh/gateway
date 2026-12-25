"""A mounted single-page app: build files with a hash in their name are cached for good; the files that keep one name are
always re-checked.

The service worker, the web manifest and a logo have fixed names. If the browser held them for a year, a new version
could never arrive, so they are served `no-cache` like the entry page."""

from types import SimpleNamespace

import pytest
from gateway import GatewayProvider

IMMUTABLE = "public, max-age=31536000, immutable"


@pytest.fixture
def app(tmp_path):
    dist = tmp_path / "dist"
    (dist / "assets").mkdir(parents=True)
    (dist / "index.html").write_text("<html></html>")
    (dist / "sw.js").write_text("self.addEventListener('install', () => self.skipWaiting());")
    (dist / "manifest.webmanifest").write_text('{"name": "x"}')
    (dist / "arc.svg").write_text("<svg/>")
    (dist / "assets" / "index-DHDKVY9B.js").write_text("console.log(1)")
    gateway = GatewayProvider(SimpleNamespace(has=lambda _: False), rate_limit_enabled=False, access_log="off")
    gateway.mount_spa(dist, prefix="admin")
    return gateway


@pytest.mark.parametrize("path, cache", [
    ("/admin/", "no-cache"),
    ("/admin/sw.js", "no-cache"),
    ("/admin/manifest.webmanifest", "no-cache"),
    ("/admin/assets/index-DHDKVY9B.js", IMMUTABLE),
    ("/admin/arc.svg", "no-cache"),
])
async def test_each_file_gets_its_cache_rule(app, path, cache):
    body, _type, cache_control = await app._try_serve_spa(path)
    assert body
    assert cache_control == cache


async def test_the_worker_and_the_manifest_are_sent_with_the_right_type(app):
    _, worker_type, _ = await app._try_serve_spa("/admin/sw.js")
    _, manifest_type, _ = await app._try_serve_spa("/admin/manifest.webmanifest")
    assert worker_type in ("text/javascript", "application/javascript")
    assert manifest_type == "application/manifest+json"
