"""`arc gateway serve --reload` restarts for source changes only, and watches the code rather than the project."""

import re

from gateway.cli import RELOAD_IGNORE_PATTERNS, build_granian_argv


def argv(tmp_path, **options):
    return build_granian_argv("granian", "app:app", host="127.0.0.1", port=8001, workers=2, reload_root=tmp_path, **options)


def values(line, flag):
    return [line[i + 1] for i, part in enumerate(line) if part == flag]


def test_reload_watches_the_kernel_and_the_plugins_only(tmp_path):
    for folder in ("arc", "plugins", "logs"):
        (tmp_path / folder).mkdir()
    line = argv(tmp_path, reload=True)

    assert "--reload" in line and "--reload-ignore-worker-failure" in line
    assert values(line, "--reload-paths") == [str(tmp_path / "arc"), str(tmp_path / "plugins")]


def test_a_folder_that_is_not_there_is_not_watched(tmp_path):
    (tmp_path / "plugins").mkdir()

    assert values(argv(tmp_path, reload=True), "--reload-paths") == [str(tmp_path / "plugins")]


def test_only_python_sources_restart_the_server():
    def ignored(name):
        return any(re.search(pattern, name) for pattern in RELOAD_IGNORE_PATTERNS)

    assert not ignored("addon.py")
    for name in ("errors.jsonl", "__init__.pyi", "Employee.json", "DataBrowser.tsx", "README.md", "test_addon.py", "conftest.py"):
        assert ignored(name), name


def test_without_reload_nothing_is_added(tmp_path):
    assert not any(part.startswith("--reload") for part in argv(tmp_path))
