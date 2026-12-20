from __future__ import annotations

import io
import itertools
import json
import subprocess
import tarfile
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from esphome_device_builder.helpers import package_publish

REV0, REV1, REV3 = MEMBERS = ["max-rev0", "max-rev1", "max-rev3"]


def _ipk(folder: Path, abi: int) -> Path:
    control = f"Package: demo\nVersion: 1\nArchitecture: esp32p4\nESPHome-ABI: {abi}\n".encode()
    packed = io.BytesIO()
    with tarfile.open(fileobj=packed, mode="w:gz") as tar:
        member = tarfile.TarInfo("./control")
        member.size = len(control)
        tar.addfile(member, io.BytesIO(control))
    data = packed.getvalue()
    header = f"{'control.tar.gz':<16}{0:<12}{0:<6}{0:<6}{'100644':<8}{len(data):<10}`\n".encode()
    path = folder / f"demo_{abi}.ipk"
    path.write_bytes(b"!<arch>\n" + header + data + b"\n" * (len(data) % 2))
    return path


class Repository:
    def __init__(self, tmp_path: Path) -> None:
        self.root = tmp_path / "repo"
        self.root.mkdir()
        self.ipks = tmp_path / "ipks"
        self.ipks.mkdir()

    def publish(
        self, abi: int, device: str, name: str | None = None, *, verified: bool = True
    ) -> None:
        build_round = None
        if name is not None:
            build_round = {
                "round": name,
                "commit": f"c{abi}",
                "members": MEMBERS,
                "verified": verified,
                "image": {"url": f"u{abi}"},
            }
        package_publish.publish(
            [_ipk(self.ipks, abi)], self.root, "esp32p4", device, "1", build_round=build_round
        )

    def complete(self, first: int, name: str) -> None:
        for offset, device in enumerate((REV1, REV3, REV0)):
            self.publish(first + offset, device, name)

    def release(self, name: str, number: str) -> None:
        path = self.root / "index.json"
        catalog = json.loads(path.read_text(encoding="utf-8"))
        for build in catalog["builds"]:
            if build.get("round") == name:
                build["release"] = number
        path.write_text(json.dumps(catalog), encoding="utf-8")

    def builds(self) -> dict[int, dict]:
        builds = json.loads((self.root / "index.json").read_text(encoding="utf-8"))["builds"]
        found = {int(build["id"], 16): build for build in builds}
        assert {f"{abi:08x}" for abi in found} == {p.name for p in self.root.iterdir() if p.is_dir()}
        offered = [build for build in builds if "image" in build and build["verified"]]
        offered.sort(key=lambda build: build["published"])
        assert [build["id"] for build in self.updates()] == [build["id"] for build in offered]
        return found

    def updates(self) -> list[dict]:
        return json.loads((self.root / "updates.json").read_text(encoding="utf-8"))["builds"]

    def rounds(self) -> set[str | None]:
        return {build.get("round") for build in self.builds().values()}


@pytest.fixture(autouse=True)
def clock(monkeypatch: pytest.MonkeyPatch) -> None:
    seconds = itertools.count(1000)
    fake = SimpleNamespace(
        time=lambda: next(seconds), monotonic=time.monotonic, sleep=time.sleep
    )
    monkeypatch.setattr(package_publish, "time", fake)


@pytest.fixture
def repository(tmp_path: Path) -> Repository:
    return Repository(tmp_path)


def test_build_without_round_replaces_its_earlier_build(repository: Repository) -> None:
    repository.publish(1, "panel")
    repository.publish(2, "other")
    repository.publish(3, "panel")
    assert set(repository.builds()) == {2, 3}


def test_last_three_test_rounds_stay(repository: Repository) -> None:
    for number in range(1, 6):
        repository.complete(number * 10, f"r{number}")
    assert repository.rounds() == {"r3", "r4", "r5"}


def test_last_complete_round_survives_partial_rounds(repository: Repository) -> None:
    repository.complete(10, "full")
    for number in range(1, 6):
        repository.publish(100 + number, REV1, f"p{number}")
    assert repository.rounds() == {"full", "p3", "p4", "p5"}
    assert {10, 11, 12} <= set(repository.builds())


def test_builds_from_before_the_rounds_count_as_one_round(repository: Repository) -> None:
    for abi, device in ((1, REV1), (2, REV3), (3, REV0)):
        repository.publish(abi, device)
    repository.publish(10, REV1, "r1")
    assert set(repository.builds()) == {1, 2, 3, 10}
    for number in range(2, 5):
        repository.complete(number * 10, f"r{number}")
    assert repository.rounds() == {"r2", "r3", "r4"}


def test_releases_kept_by_major_and_current(repository: Repository) -> None:
    numbers = ["1.0", "1.1", "2.0", "2.9", "2.10", "3.0", "4.0", "4.1", "4.2"]
    for position, number in enumerate(numbers, 1):
        repository.complete(position * 10, f"v{number}")
        repository.release(f"v{number}", number)
    repository.complete(200, "test")
    assert repository.rounds() == {"v2.10", "v3.0", "v4.1", "v4.2", "test"}


def test_release_takes_no_place_of_a_test_round(repository: Repository) -> None:
    repository.complete(10, "good")
    repository.complete(20, "v1")
    repository.release("v1", "1.0")
    for number in range(1, 4):
        repository.publish(100 + number, REV1, f"p{number}")
    assert repository.rounds() == {"good", "v1", "p1", "p2", "p3"}


def test_round_moves_to_the_end_with_each_of_its_builds(repository: Repository) -> None:
    repository.publish(10, REV1, "r1")
    repository.publish(20, REV1, "r2")
    repository.publish(11, REV3, "r1")
    repository.publish(30, REV1, "r3")
    repository.publish(40, REV1, "r4")
    assert set(repository.builds()) == {10, 11, 30, 40}


def test_published_round_stays_even_as_an_old_release(repository: Repository) -> None:
    for position, number in enumerate(["1.0", "1.1", "1.2"], 1):
        repository.complete(position * 10, f"v{number}")
        repository.release(f"v{number}", number)
    repository.publish(13, REV1, "v1.0")
    assert 13 in repository.builds()


def test_republished_build_keeps_its_release(repository: Repository) -> None:
    repository.complete(10, "r1")
    repository.release("r1", "1.0")
    repository.publish(10, REV1, "r1")
    assert repository.builds()[10]["release"] == "1.0"
    repository.publish(10, REV1)
    entry = repository.builds()[10]
    assert (entry["release"], entry["round"], entry["commit"]) == ("1.0", "r1", "c10")


def test_wrong_release_number_changes_nothing(repository: Repository) -> None:
    repository.complete(10, "r1")
    repository.release("r1", "one")
    with pytest.raises(ValueError, match=r"MAJOR\.MINOR"):
        repository.publish(20, REV1, "r2")
    assert set(repository.builds()) == {10, 11, 12}


def test_rounds_leave_other_devices_alone(repository: Repository) -> None:
    repository.publish(1, "panel")
    for number in range(1, 6):
        repository.complete(number * 10, f"r{number}")
    assert 1 in repository.builds()


def test_build_without_round_spares_rounds_and_releases(repository: Repository) -> None:
    repository.publish(9, REV1)
    path = repository.root / "index.json"
    catalog = json.loads(path.read_text(encoding="utf-8"))
    catalog["builds"][0]["release"] = "1.0"
    path.write_text(json.dumps(catalog), encoding="utf-8")
    repository.publish(10, REV1, "r1")
    repository.publish(11, REV1)
    assert set(repository.builds()) == {9, 10, 11}


def test_device_outside_its_round_is_refused(repository: Repository) -> None:
    with pytest.raises(ValueError, match="no member"):
        repository.publish(1, "panel", "r1")


def test_release_marks_the_newest_builds_of_the_round(repository: Repository) -> None:
    repository.complete(10, "r1")
    repository.publish(13, REV1, "r1")
    marked = package_publish.release(repository.root, "0.1", "r1", set(MEMBERS))
    assert sorted(int(build["id"], 16) for build in marked) == [11, 12, 13]
    assert {abi for abi, build in repository.builds().items() if "release" in build} == {11, 12, 13}
    urls = {build["image"]["url"] for build in repository.updates() if "release" in build}
    assert urls == {"u11", "u12", "u13"}
    for number in range(2, 7):
        repository.complete(number * 20, f"r{number}")
    assert repository.rounds() == {"r1", "r4", "r5", "r6"}


def test_newest_update_is_the_last_first_published(repository: Repository) -> None:
    repository.publish(10, REV1, "r1")
    repository.publish(20, REV1, "r2")
    repository.publish(10, REV1, "r1")
    assert [build["id"] for build in repository.updates()] == [f"{10:08x}", f"{20:08x}"]


def test_build_with_findings_is_no_update(repository: Repository) -> None:
    repository.publish(10, REV1, "r1")
    repository.publish(11, REV3, "r1", verified=False)
    assert set(repository.builds()) == {10, 11}
    assert [build["id"] for build in repository.updates()] == [f"{10:08x}"]


def test_withdrawn_number_can_be_given_again(repository: Repository) -> None:
    repository.complete(10, "r1")
    repository.complete(20, "r2")
    package_publish.release(repository.root, "1.0", "r2", set(MEMBERS))
    package_publish.withdraw(repository.root, "1.0", set(MEMBERS))
    assert not any("release" in build for build in repository.builds().values())
    package_publish.release(repository.root, "0.1", "r2", set(MEMBERS))
    with pytest.raises(ValueError, match=r"no release 1\.0"):
        package_publish.withdraw(repository.root, "1.0", set(MEMBERS))


def test_image_must_be_online_in_full(
    repository: Repository, monkeypatch: pytest.MonkeyPatch
) -> None:
    class Answer(io.BytesIO):
        headers = {"Content-Length": "5"}

    monkeypatch.setattr(package_publish.urllib.request, "urlopen", lambda *_, **__: Answer())
    build = {"id": "1", "image": {"url": "https://example.test/image", "size": 5}}
    package_publish.check_images([build])
    build["image"]["size"] = 6
    with pytest.raises(ValueError, match="has 5 bytes, not 6"):
        package_publish.check_images([build])


def test_release_drops_what_it_replaces(repository: Repository) -> None:
    for position, number in enumerate(["1.0", "1.1", "1.2"], 1):
        repository.complete(position * 10, f"v{number}")
        package_publish.release(repository.root, number, f"v{number}", set(MEMBERS))
    assert repository.rounds() == {"v1.1", "v1.2"}


@pytest.mark.parametrize(
    ("number", "name", "reason"),
    [
        ("0.1", "new", "not above"),
        ("0.0", "new", "not above"),
        ("one", "new", "MAJOR"),
        ("0.2", "old", "released already"),
        ("0.2", "partial", "lacks max-rev0, max-rev3"),
        ("0.2", "unknown", "lacks"),
        ("0.2", "unchecked", "package check"),
        ("0.2", "older", "not newer"),
        ("0.02", "new", "MAJOR"),
    ],
)
def test_release_refused(repository: Repository, number: str, name: str, reason: str) -> None:
    repository.complete(50, "older")
    repository.complete(10, "old")
    package_publish.release(repository.root, "0.1", "old", set(MEMBERS))
    repository.complete(20, "new")
    repository.complete(50, "older")
    repository.publish(30, REV1, "partial")
    repository.publish(40, REV1, "unchecked")
    repository.publish(41, REV3, "unchecked")
    repository.publish(42, REV0, "unchecked", verified=False)
    before = repository.builds()
    with pytest.raises(ValueError, match=reason):
        package_publish.release(repository.root, number, name, set(MEMBERS))
    assert repository.builds() == before


def test_release_needs_the_packages(repository: Repository) -> None:
    repository.complete(10, "r1")
    (repository.root / f"{11:08x}" / "Packages").unlink()
    with pytest.raises(ValueError, match="no image or no packages"):
        package_publish.release(repository.root, "0.1", "r1", set(MEMBERS))


def _git(*args: str, cwd: Path | None = None) -> str:
    identity = ["-c", "user.name=t", "-c", "user.email=t@localhost"]
    done = subprocess.run(
        ["git", *identity, *args], cwd=cwd, check=True, capture_output=True, text=True
    )
    return done.stdout.strip()


class Server:
    def __init__(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        self.tmp_path = tmp_path
        self.remote = tmp_path / "remote.git"
        _git("init", "-q", "--bare", "-b", "main", str(self.remote))
        self.setup = tmp_path / "setup"
        self.setup.mkdir()
        self.clone = self.setup / "clone"
        _git("clone", "-q", str(self.remote), str(self.clone))
        _git("commit", "-q", "--allow-empty", "-m", "start", cwd=self.clone)
        _git("push", "-q", "-u", "origin", "HEAD:main", cwd=self.clone)
        (self.setup / "repository").write_text(str(self.remote), encoding="utf-8")
        (self.setup / "deploy_key").write_text("", encoding="utf-8")
        monkeypatch.setattr(package_publish, "SETUP_DIR", self.setup)

    def publish(self, abi: int, device: str) -> str | None:
        build = self.tmp_path / f"build{abi}"
        if not build.is_dir():
            (build / "src").mkdir(parents=True)
            (build / "build" / "packages").mkdir(parents=True)
            source = f"component_as_lib_abi_id = {abi}u;"
            (build / "src" / "main.cpp").write_text(source, encoding="utf-8")
            _ipk(build / "build" / "packages", abi)
        storage = self.tmp_path / f"{abi}.json"
        storage.write_text(json.dumps({"name": device, "build_path": str(build)}), encoding="utf-8")
        build_round = {
            "round": "r1",
            "commit": "abc",
            "members": MEMBERS,
            "verified": True,
            "image": {"url": f"u{abi}"},
        }
        return package_publish.publish_storage(storage, build_round)

    def online(self, name: str) -> dict[int, dict]:
        shown = _git("-C", str(self.remote), "show", f"main:{name}")
        return {int(build["id"], 16): build for build in json.loads(shown)["builds"]}

    def folders(self) -> set[str]:
        return set(_git("-C", str(self.remote), "ls-tree", "-d", "--name-only", "main").split())


@pytest.fixture
def server(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Server:
    return Server(tmp_path, monkeypatch)


def test_failed_push_is_published_again(server: Server, monkeypatch: pytest.MonkeyPatch) -> None:
    real = package_publish._git

    def refuse(*args: str, cwd: Path | None = None) -> str:
        if args[0] == "push":
            raise package_publish.GitError(1, ["git", "push"], "", "no network")
        return real(*args, cwd=cwd)

    monkeypatch.setattr(package_publish, "_git", refuse)
    with pytest.raises(package_publish.GitError, match="git push: no network"):
        server.publish(7, REV1)
    monkeypatch.setattr(package_publish, "_git", real)
    other = server.tmp_path / "other"
    _git("clone", "-q", str(server.remote), str(other))
    _git("commit", "-q", "--allow-empty", "-m", "another writer", cwd=other)
    _git("push", "-q", "origin", "HEAD:main", cwd=other)
    assert server.publish(7, REV1) == "00000007"
    assert set(server.online("updates.json")) == {7}
    assert "another writer" in _git("-C", str(server.remote), "log", "--format=%s", "main")


def test_push_in_between_is_no_failure(server: Server, monkeypatch: pytest.MonkeyPatch) -> None:
    other = server.tmp_path / "other"
    _git("clone", "-q", str(server.remote), str(other))
    real = package_publish._git
    pushes = []

    def race(*args: str, cwd: Path | None = None) -> str:
        if args[0] == "push":
            pushes.append(args)
            if len(pushes) == 1:
                _git("commit", "-q", "--allow-empty", "-m", "another writer", cwd=other)
                _git("push", "-q", "origin", "HEAD:main", cwd=other)
        return real(*args, cwd=cwd)

    monkeypatch.setattr(package_publish, "_git", race)
    server.publish(7, REV1)
    assert len(pushes) == 2
    assert set(server.online("updates.json")) == {7}


def test_git_failure_names_its_reason(server: Server) -> None:
    (server.clone / ".git" / "index.lock").write_text("", encoding="utf-8")
    with pytest.raises(package_publish.GitError, match=r"git reset: .*index\.lock"):
        server.publish(7, REV1)


def test_leftovers_of_a_killed_publish_stay_offline(server: Server) -> None:
    server.publish(7, REV1)
    (server.clone / "0000000b").mkdir()
    (server.clone / "0000000b" / "Packages").write_text("half", encoding="utf-8")
    (server.clone / "index.json").write_text("half", encoding="utf-8")
    server.publish(8, REV3)
    assert server.folders() == {"00000007", "00000008"}


def test_index_names_the_git_object_of_each_package(server: Server) -> None:
    server.publish(11, REV0)
    folder = server.clone / "0000000b"
    index = (folder / "Packages").read_text(encoding="utf-8")
    fields = dict(line.split(": ", 1) for line in index.splitlines() if line)
    stored = _git("rev-parse", f"HEAD:0000000b/{fields['Filename']}", cwd=server.clone)
    assert fields["Git-Blob"] == stored.strip()


def test_same_build_twice_needs_no_second_commit(server: Server) -> None:
    server.publish(7, REV1)
    server.publish(7, REV1)
    assert _git("-C", str(server.remote), "rev-list", "--count", "main") == "2"


def test_release_command(
    server: Server, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    for abi, device in ((1, REV1), (2, REV3), (3, REV0)):
        server.publish(abi, device)
    checked = []
    monkeypatch.setattr(package_publish, "check_images", checked.extend)
    members = [part for device in MEMBERS for part in ("--member", device)]

    def command(*args: str) -> tuple[int, str, str]:
        monkeypatch.setattr("sys.argv", ["p", *args, *members])
        code = package_publish.main()
        return code, *capsys.readouterr()

    def releases() -> set[str | None]:
        return {build.get("release") for build in server.online("index.json").values()}

    code, out, _ = command("release", "0.1", "--round", "r1")
    assert (code, len(checked), releases()) == (0, 3, {None})
    assert "would mark: max-rev0 00000003, max-rev1 00000001, max-rev3 00000002" in out
    assert command("release", "0.1", "--round", "r1", "--yes")[0] == 0
    assert releases() == {"0.1"}
    assert "max-rev1  00000001" in command("rounds")[1]
    code, _, err = command("release", "0.1", "--round", "r1", "--yes")
    assert (code, "not above" in err) == (1, True)
    assert command("withdraw", "0.1", "--yes")[0] == 0
    assert releases() == {None}


def test_publish_storage_pushes_the_round(server: Server) -> None:
    assert server.publish(7, REV1) == "00000007"
    entry = server.online("index.json")[7]
    assert (entry["round"], entry["commit"], entry["packages"]) == ("r1", "abc", ["demo"])
    assert server.online("updates.json")[7]["image"] == {"url": "u7"}
