from __future__ import annotations

import io
import json
import subprocess
import tarfile
from pathlib import Path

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

    def publish(self, abi: int, device: str, name: str | None = None) -> None:
        build_round = None
        if name is not None:
            build_round = {"round": name, "commit": f"c{abi}", "members": MEMBERS}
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
        return found

    def rounds(self) -> set[str | None]:
        return {build.get("round") for build in self.builds().values()}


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


def test_publish_storage_pushes_the_round(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    remote = tmp_path / "remote.git"
    subprocess.run(["git", "init", "-q", "--bare", "-b", "main", str(remote)], check=True)
    setup = tmp_path / "setup"
    setup.mkdir()
    subprocess.run(["git", "clone", "-q", str(remote), str(setup / "clone")], check=True)
    for args in (
        ["commit", "-q", "--allow-empty", "-m", "start"],
        ["push", "-q", "-u", "origin", "HEAD:main"],
    ):
        identity = ["-c", "user.name=t", "-c", "user.email=t@localhost"]
        subprocess.run(["git", *identity, *args], cwd=setup / "clone", check=True)
    (setup / "repository").write_text(str(remote), encoding="utf-8")
    (setup / "deploy_key").write_text("", encoding="utf-8")
    monkeypatch.setattr(package_publish, "SETUP_DIR", setup)
    build = tmp_path / "build"
    (build / "src").mkdir(parents=True)
    (build / "build" / "packages").mkdir(parents=True)
    (build / "src" / "main.cpp").write_text("component_as_lib_abi_id = 7u;", encoding="utf-8")
    _ipk(build / "build" / "packages", 7)
    storage = tmp_path / "storage.json"
    storage.write_text(json.dumps({"name": REV1, "build_path": str(build)}), encoding="utf-8")
    build_round = {"round": "r1", "commit": "abc", "members": MEMBERS}
    assert package_publish.publish_storage(storage, build_round) == "00000007"
    shown = subprocess.run(
        ["git", "-C", str(remote), "show", "main:index.json"], capture_output=True, text=True, check=True
    )
    entry = json.loads(shown.stdout)["builds"][0]
    assert (entry["round"], entry["commit"], entry["packages"]) == ("r1", "abc", ["demo"])
