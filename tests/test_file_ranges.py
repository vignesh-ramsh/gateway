"""FileResponse: a client may ask for a part of a file, to seek in a video or to go on with a download that broke off."""

import os

import pytest
from gateway.request import FileResponse
from gateway_fakes import make_gateway, request

CONTENT = bytes(range(256)) * 2500  # more than two of the pieces it is sent in
SIZE = len(CONTENT)


@pytest.fixture
def file(tmp_path):
    (tmp_path / "film.bin").write_bytes(CONTENT)
    (tmp_path / "empty.bin").write_bytes(b"")
    return tmp_path / "film.bin"


@pytest.fixture
def app(file):
    gateway = make_gateway()

    async def film(req):
        return FileResponse(file, headers={"Content-Disposition": "inline"})

    async def once(req):
        return FileResponse(file, ranges=False)

    async def empty(req):
        return FileResponse(file.with_name("empty.bin"))

    async def gone(req):
        return FileResponse(file.with_name("gone.bin"))

    for name, handler in {"film": film, "once": once, "empty": empty, "gone": gone}.items():
        gateway.add_route("GET", f"/{name}", handler)
    return gateway


@pytest.mark.parametrize(("asked", "first", "last"), [
    ("bytes=0-0", 0, 0), ("bytes=0-", 0, SIZE - 1), ("bytes=100-299999", 100, 299999), ("bytes=639990-", 639990, SIZE - 1),
    ("bytes=-10", SIZE - 10, SIZE - 1), ("bytes=-9999999", 0, SIZE - 1), ("bytes=5-9999999", 5, SIZE - 1), ("BYTES = 5 - 9", 5, 9),
])  # fmt: skip
async def test_a_part(app, asked, first, last):
    answer = await request(app, "GET", "/film", headers={"range": asked})
    assert (answer.status_code, answer.headers["content-range"]) == (206, f"bytes {first}-{last}/{SIZE}")
    assert answer.content == CONTENT[first : last + 1] and answer.headers["content-length"] == str(last - first + 1)
    assert answer.headers["content-disposition"] == "inline"


@pytest.mark.parametrize("asked", [None, "bytes=9-5", "bytes=-", "bytes=0-1,5-6", "pages=1-2", "bytes=a-b", "", "bytes=" + "9" * 5000 + "-"])
async def test_the_whole_file_when_there_is_nothing_to_understand(app, asked):
    answer = await request(app, "GET", "/film", headers={} if asked is None else {"range": asked})
    assert (answer.status_code, answer.content) == (200, CONTENT)
    assert answer.headers["accept-ranges"] == "bytes" and "content-range" not in answer.headers


@pytest.mark.parametrize(("path", "asked", "size"), [
    ("/film", f"bytes={SIZE}-", SIZE), ("/film", "bytes=-0", SIZE), ("/empty", "bytes=0-", 0), ("/empty", "bytes=-5", 0),
])  # fmt: skip
async def test_a_part_the_file_does_not_have(app, path, asked, size):
    answer = await request(app, "GET", path, headers={"range": asked})
    assert (answer.status_code, answer.headers["content-range"], answer.content) == (416, f"bytes */{size}", b"")


async def test_going_on_with_another_version_of_the_file_starts_again(app, file):
    etag = (await request(app, "GET", "/film")).headers["etag"]
    asked = {"range": "bytes=5-9", "if-range": etag}
    assert (await request(app, "GET", "/film", headers=asked)).content == CONTENT[5:10]
    file.write_bytes(b"new" + CONTENT[3:])
    os.utime(file, ns=(1, 1))
    answer = await request(app, "GET", "/film", headers=asked)
    assert (answer.status_code, answer.content[:3], len(answer.content)) == (200, b"new", SIZE)


async def test_a_link_that_works_once_sends_the_whole_file(app):
    answer = await request(app, "GET", "/once", headers={"range": "bytes=0-9"})
    assert (answer.status_code, answer.content) == (200, CONTENT)
    assert "accept-ranges" not in answer.headers


async def test_a_file_that_is_gone_is_a_404(app):
    assert (await request(app, "GET", "/gone", headers={"range": "bytes=0-9"})).status_code == 404
