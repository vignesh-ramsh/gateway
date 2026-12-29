"""read_multipart_stream: a file sent in pieces arrives whole on disk, and a refused upload leaves nothing there."""

import asyncio
import hashlib
from types import SimpleNamespace

import pytest

from gateway.multipart import parse_multipart_form
from gateway.multipart_stream import UploadNoRoom, read_multipart_stream
from gateway.request import HTTPError

CONTENT = bytes(range(256)) * 40


def _read(spool_dir, body, piece=700, **limits):
    async def chunks():
        for start in range(0, len(body), piece):
            yield body[start : start + piece]

    request = SimpleNamespace(
        headers={"content-type": "multipart/form-data; boundary=XbX"}, stream=SimpleNamespace(chunks=chunks)
    )
    return asyncio.run(read_multipart_stream(request, spool_dir=spool_dir, **{"max_file_bytes": 1 << 20, **limits}))


def _body(content=CONTENT, end=b"\r\n--XbX--\r\n"):
    return (
        b'--XbX\r\nContent-Disposition: form-data; name="note"\r\n\r\nhello\r\n'
        b'--XbX\r\nContent-Disposition: form-data; name="file"; filename="a.bin"\r\n'
        b"Content-Type: application/x-thing\r\n\r\n" + content + end
    )


@pytest.mark.parametrize("piece", [1, 700, 1 << 20])
def test_a_file_and_a_field_arrive_whole(tmp_path, piece):
    form = _read(tmp_path, _body(), piece)
    file = form.files["file"]
    assert form.fields == {"note": "hello"}
    assert (file.field, file.filename, file.content_type, file.size) == ("file", "a.bin", "application/x-thing", len(CONTENT))
    assert file.path.read_bytes() == CONTENT
    assert file.sha256 == hashlib.sha256(CONTENT).hexdigest()
    form.discard()
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize(
    ("body", "limits", "status"),
    [(_body(), {"max_file_bytes": 100}, 413), (_body(end=b""), {}, 400), (_body(), {"max_parts": 1}, 400)],
)
def test_a_refused_upload_leaves_no_file(tmp_path, body, limits, status):
    with pytest.raises(HTTPError) as refused:
        _read(tmp_path, body, **limits)
    assert refused.value.status_code == status
    assert list(tmp_path.iterdir()) == []


def test_a_full_disk_is_a_503():
    assert (UploadNoRoom.http_status, str(UploadNoRoom())) == (503, "no room left on the disk to receive an upload")


def _two_files(first, second):
    part = 'Content-Disposition: form-data; name="{}"; filename="{}"\r\n\r\n{}\r\n'
    return "".join(f"--XbX\r\n{part.format(name, f'{n}.txt', n)}" for n, name in enumerate((first, second))).encode() + b"--XbX--\r\n"


def test_two_files_under_one_name_are_refused_not_lost(tmp_path):
    for read in (lambda body: _read(tmp_path, body, max_files=5), lambda body: parse_multipart_form(body, "multipart/form-data; boundary=XbX")):
        assert set(read(_two_files("a", "b")).files) == {"a", "b"}
        for path in tmp_path.iterdir():
            path.unlink()
        with pytest.raises(HTTPError) as refused:
            read(_two_files("a", "a"))
        assert (refused.value.status_code, refused.value.detail["field"]) == (400, "a")
        assert list(tmp_path.iterdir()) == []
