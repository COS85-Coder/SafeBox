import os
import stat
from types import SimpleNamespace

import pytest
from conftest import symlink

from safebox.errors import SafeBoxError
from safebox.policy import CopyFilter, GitIgnore, is_redirect, normalize_rel, resolve_in_root
from safebox.workspace import build_diff, entry_for, file_patch, scan_host

SECRETS = [
    ".env",
    ".ENV",
    ".env.local",
    "prod.env",
    "server.pem",
    "tls.KEY",
    "cert.p12",
    "my_secret.txt",
    "Secrets/a.txt",
    "aws_credentials.json",
    ".ssh/config",
    ".aws/config",
    "id_rsa",
    "deep/er/.env",
    ".npmrc",
    ".git-credentials",
]


@pytest.mark.parametrize("rel", SECRETS)
def test_secret_names_never_copied_even_if_unignored(tmp_path, rel):
    (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
    (tmp_path / rel).write_text("x")
    (tmp_path / "ok.py").write_text("x")
    (tmp_path / ".gitignore").write_text(f"!{rel}\n!*\n")
    scan = scan_host(tmp_path)
    assert set(scan["files"]) == {".gitignore", "ok.py"}
    assert [e["reason"].split(":")[0] for e in scan["excluded_files"]] == ["secret_name"]


def test_manifest_lists_both_sides(project):
    (project / ".git").mkdir()
    (project / ".git" / "config").write_text("url = https://user:token@example.com")
    (project / "build").mkdir()
    (project / "build" / "x.o").write_text("x")
    (project / "notes.md").write_text("key: " + "AKIA" + "ABCDEFGHIJKLMNOP")
    scan = scan_host(project)
    assert set(scan["files"]) == {".gitignore", "calc.py", "old.txt", "logo.bin", "tests/test_calc.py"}
    assert {e["path"]: e["reason"] for e in scan["excluded_files"]} == {
        ".env": "secret_name:.env",
        ".git/": "vcs_metadata",
        "build/": "gitignore",
        "debug.log": "gitignore",
        "notes.md": "secret_content",
    }
    assert scan["files"]["logo.bin"] == entry_for(b"\x00\x01\x02")


def test_host_symlinks_are_not_followed(project, tmp_path):
    (tmp_path / "outside").mkdir()
    (tmp_path / "outside" / "data.txt").write_text("private")
    symlink(project / "link_dir", tmp_path / "outside", True)
    symlink(project / "link_file", tmp_path / "outside" / "data.txt")
    scan = scan_host(project)
    assert not any("link" in p for p in scan["files"])
    assert sum(e["reason"] == "symlink_or_junction" for e in scan["excluded_files"]) == 2


@pytest.mark.parametrize(
    ("path", "code"),
    [
        ("../../etc/passwd", "PATH_ESCAPE"),
        ("a/../../b", "PATH_ESCAPE"),
        ("..\\..\\x", "PATH_ESCAPE"),
        ("/etc/passwd", "PATH_ESCAPE"),
        ("\\\\server\\share", "PATH_ESCAPE"),
        ("C:\\Windows\\x", "PATH_ESCAPE"),
        ("c:x", "PATH_ESCAPE"),
        ("a.txt:stream", "PATH_INVALID"),
        (".env.", "PATH_INVALID"),
        (".env ", "PATH_INVALID"),
        ("dir/NUL", "PATH_INVALID"),
        ("con.txt", "PATH_INVALID"),
        ("a\x00b", "PATH_INVALID"),
        ("a\nb", "PATH_INVALID"),
        ("", "PATH_INVALID"),
        (None, "PATH_INVALID"),
        (7, "PATH_INVALID"),
    ],
)
def test_hostile_paths(path, code):
    with pytest.raises(SafeBoxError) as err:
        normalize_rel(path)
    assert err.value.code == code


def test_normal_paths():
    assert normalize_rel("a\\b/./c.py") == "a/b/c.py"
    assert normalize_rel("文档/说明 1.md") == "文档/说明 1.md"
    assert normalize_rel(".", allow_root=True) == ""


def test_link_in_any_component_is_refused(tmp_path):
    (tmp_path / "root" / "real").mkdir(parents=True)
    symlink(tmp_path / "root" / "link", tmp_path, True)
    symlink(tmp_path / "root" / "dangling", tmp_path / "nowhere")
    symlink(tmp_path / "root" / "inside", tmp_path / "root" / "real", True)
    for rel in ("link", "link/x/y", "dangling", "inside/new.txt"):
        with pytest.raises(SafeBoxError) as err:
            resolve_in_root(tmp_path / "root", rel)
        assert err.value.code == "SYMLINK_REJECTED"
    assert resolve_in_root(tmp_path / "root", "real/new/deep.txt").name == "deep.txt"


def test_windows_reparse_points_by_attributes():
    def fake(tag, attributes=0x400):
        return SimpleNamespace(st_mode=stat.S_IFDIR, st_file_attributes=attributes, st_reparse_tag=tag)

    assert is_redirect(fake(0xA0000003))  # junction
    assert is_redirect(fake(0xA000000C))  # symlink
    assert not is_redirect(fake(0x9000001A))  # OneDrive placeholder
    assert not is_redirect(fake(0, attributes=0x10))


@pytest.mark.skipif(os.name != "nt", reason="real junctions exist on Windows only")
def test_real_junction(tmp_path):
    import _winapi

    (tmp_path / "root").mkdir()
    _winapi.CreateJunction(str(tmp_path), str(tmp_path / "root" / "j"))
    with pytest.raises(SafeBoxError):
        resolve_in_root(tmp_path / "root", "j/x")


IGNORE_FILES = {
    "": "*.log\n!keep.log\n/only_root\nbuild/\ndoc/*.txt\n**/cache\na/**/z\nabc/**\nfoo[0-9]?.c\n\\#hash\n\\!bang\ntrail   \n"
    "# comment\nx/y\n[!a]q\n",
    "sub": "!special.log\n/local\n*.tmp\n",
}
IGNORE_PATHS = [
    "a.log",
    "keep.log",
    "sub/b.log",
    "sub/special.log",
    "only_root",
    "sub/only_root",
    "build/x",
    "sub/build/x",
    "buildx",
    "doc/a.txt",
    "doc/s/a.txt",
    "sub/doc/a.txt",
    "cache/x",
    "q/cache",
    "a/z",
    "a/b/z",
    "a/b/c/z",
    "abc/x/y",
    "foo1x.c",
    "foox.c",
    "#hash",
    "!bang",
    "trail",
    "x/y",
    "sub/x/y",
    "bq",
    "aq",
    "sub/local",
    "sub/deep/local",
    "sub/n.tmp",
    "n.tmp",
]


def test_gitignore_agrees_with_git(tmp_path, git):
    git(tmp_path, "init", "-q")
    for rel in IGNORE_PATHS:
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text("")
    for folder, text in IGNORE_FILES.items():
        (tmp_path / folder / ".gitignore").write_text(text)
    listed = git(tmp_path, "ls-files", "-z", "-o", "--exclude-per-directory=.gitignore", check=True).stdout
    kept_by_git = set(listed.decode().strip("\0").split("\0"))
    rules = CopyFilter(GitIgnore(IGNORE_FILES))
    kept_by_us = {p for p in IGNORE_PATHS if rules.exclude_reason_deep(p) is None}
    assert kept_by_us == kept_by_git - {".gitignore", "sub/.gitignore"}


def test_patches_apply_with_git(tmp_path, git):
    old = {"a.txt": b"one\ntwo", "b c.txt": b"x\r\ny\r\n", "gone.txt": b"bye\n", "u.txt": "a\u2028b\fc\n".encode()}
    new = {"a.txt": b"one\n2\n", "b c.txt": b"x\r\nz\r\n", "u.txt": "a\u2028b\fd\n".encode(), "n/新.txt": b"new"}
    for folder, files in (("old", old), ("new", new)):
        for rel, data in files.items():
            (tmp_path / folder / rel).parent.mkdir(parents=True, exist_ok=True)
            (tmp_path / folder / rel).write_bytes(data)
    diff = build_diff(
        tmp_path / "old",
        tmp_path / "new",
        {k: entry_for(v) for k, v in old.items()},
        {k: entry_for(v) for k, v in new.items()},
    )
    done = git(tmp_path / "old", "apply", "-", input=diff["text"].encode())
    assert done.returncode == 0, done.stderr
    have = {
        p.relative_to(tmp_path / "old").as_posix(): p.read_bytes() for p in (tmp_path / "old").rglob("*") if p.is_file()
    }
    assert have == new


def test_binary_patch_is_only_announced():
    assert file_patch("x", b"\0a", b"\0b") == ("diff --git a/x b/x\nBinary files a/x and b/x differ\n", True)
