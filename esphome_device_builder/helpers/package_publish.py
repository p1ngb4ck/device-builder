from __future__ import annotations

import argparse
import base64
import datetime
import gzip
import hashlib
import io
import json
import logging
import os
import re
import shutil
import struct
import subprocess
import sys
import tarfile
import time
import urllib.request
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import TypeVar

try:
    import fcntl
except ImportError:
    fcntl = None

_LOGGER = logging.getLogger(__name__)
T = TypeVar("T")

SETUP_DIR = Path.home() / ".config" / "esphome-packages"
REPOSITORY_FILE = "repository"
DEPLOY_KEY_FILE = "deploy_key"
SIGNING_KEY_FILE = "signing.sec"
CLONE_DIR = "clone"
LOCK_FILE = "clone.lock"
CATALOG_FILE = "index.json"
UPDATES_FILE = "updates.json"
BUILD_MARKS = ("round", "commit", "verified", "image")
KEPT_MARKS = (*BUILD_MARKS, "release", "date", "published")
UPDATE_FIELDS = ("id", "board", "device", "release", "round", "commit", "published", "image")
GIT_TIMEOUT = 600
LOCK_TIMEOUT = 900
PUSH_TRIES = 3
SIGNING_KEY_ENV = "ESPHOME_PACKAGES_SIGNING_KEY"
FIRMWARE_ID = re.compile(r"component_as_lib_abi_id = (\d+)u")
PUBLISH_ERRORS = (OSError, ValueError, KeyError, tarfile.TarError, subprocess.SubprocessError)
RELEASE = re.compile(r"(0|[1-9]\d*)\.(0|[1-9]\d*)")
KEEP_TEST_ROUNDS = 3
KEEP_MAJORS = 3
KEEP_CURRENT = 2

FIELDS = (
    "Package",
    "Version",
    "Depends",
    "Architecture",
    "Section",
    "ESPHome-ABI",
    "ESPHome-Flash",
    "ESPHome-PSRAM",
    "ESPHome-IRAM",
    "ESPHome-Features",
    "ESPHome-Core",
    "ESPHome-Install",
    "Description",
)


def ar_members(data: bytes) -> dict[str, bytes]:
    if data[:8] != b"!<arch>\n":
        raise ValueError("not an ar archive")
    members = {}
    pos = 8
    while pos + 60 <= len(data):
        header = data[pos : pos + 60]
        name = header[:16].decode("ascii").strip().rstrip("/")
        size = int(header[48:58].decode("ascii").strip())
        pos += 60
        members[name] = data[pos : pos + size]
        pos += size + (size % 2)
    return members


def control_fields(ipk: bytes) -> dict[str, str]:
    members = ar_members(ipk)
    text = None
    with tarfile.open(fileobj=io.BytesIO(members["control.tar.gz"]), mode="r:gz") as tar:
        for member in tar.getmembers():
            if member.name.lstrip("./") == "control":
                text = tar.extractfile(member).read().decode("utf-8")
    if text is None:
        raise ValueError("no control file")
    fields: dict[str, str] = {}
    key = None
    for line in text.splitlines():
        if line[:1] in (" ", "\t") and key is not None:
            fields[key] += "\n" + line
        elif ":" in line:
            key, value = line.split(":", 1)
            key = key.strip()
            fields[key] = value.strip()
    return fields


def git_blob(data: bytes) -> str:
    return hashlib.sha1(b"blob %d\0" % len(data) + data, usedforsecurity=False).hexdigest()


def paragraph(fields: dict[str, str], filename: str, data: bytes) -> str:
    lines = [f"{name}: {fields[name]}" for name in FIELDS if name != "Description" and fields.get(name)]
    lines += [f"Filename: {filename}", f"Size: {len(data)}", f"SHA256sum: {hashlib.sha256(data).hexdigest()}"]
    lines.append(f"Git-Blob: {git_blob(data)}")
    if fields.get("Description"):
        lines.append(f"Description: {fields['Description']}")
    return "\n".join(lines) + "\n"


def usign_line(text: str) -> bytes:
    lines = [line.strip() for line in text.strip().splitlines() if line.strip()]
    return base64.b64decode(lines[-1], validate=True)


def secret_key(text: str) -> tuple[bytes, bytes]:
    raw = usign_line(text)
    if len(raw) != 104 or raw[:2] != b"Ed" or raw[2:4] != b"BK":
        raise ValueError("the signing key is not a usign / signify Ed25519 secret key")
    if struct.unpack(">I", raw[4:8])[0] != 0:
        raise ValueError("the signing key is encrypted; a key without passphrase is needed")
    keynum = raw[32:40]
    seckey = raw[40:104]
    if hashlib.sha512(seckey).digest()[:8] != raw[24:32]:
        raise ValueError("the signing key's checksum does not match")
    return keynum, seckey[:32]


def public_key_file(key_text: str) -> bytes:
    raw = usign_line(key_text)
    secret_key(key_text)
    keynum = raw[32:40]
    public = raw[72:104]
    line = base64.b64encode(b"Ed" + keynum + public).decode("ascii")
    return f"untrusted comment: esphome-packages public key {keynum.hex()}\n{line}\n".encode("ascii")


def sign(index: bytes, key_text: str) -> bytes:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    keynum, seed = secret_key(key_text)
    signature = Ed25519PrivateKey.from_private_bytes(seed).sign(hashlib.sha256(index).digest())
    line = base64.b64encode(b"Ed" + keynum + signature).decode("ascii")
    return f"untrusted comment: signed by key {keynum.hex()}\n{line}\n".encode("ascii")


def keygen(out: Path) -> Path:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    private = Ed25519PrivateKey.generate()
    seed = private.private_bytes(
        serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
    )
    public = private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    keynum = os.urandom(8)
    seckey = seed + public
    raw = b"Ed" + b"BK" + struct.pack(">I", 0) + bytes(16) + hashlib.sha512(seckey).digest()[:8] + keynum + seckey
    secret = out.with_suffix(".sec")
    pub = out.with_suffix(".pub")
    if secret.exists() or pub.exists():
        raise ValueError(f"{secret} or {pub} exists already")
    secret.write_text(
        f"untrusted comment: esphome-packages secret key {keynum.hex()}\n{base64.b64encode(raw).decode('ascii')}\n",
        encoding="ascii",
        newline="\n",
    )
    pub.write_text(
        f"untrusted comment: esphome-packages public key {keynum.hex()}\n"
        f"{base64.b64encode(b'Ed' + keynum + public).decode('ascii')}\n",
        encoding="ascii",
        newline="\n",
    )
    return pub


def release_number(text: str) -> tuple[int, int]:
    match = RELEASE.fullmatch(text)
    if match is None:
        raise ValueError(f"release {text!r} is not MAJOR.MINOR")
    return int(match.group(1)), int(match.group(2))


def kept_rounds(builds: list[dict], members: set[str]) -> set[str]:
    rounds: dict[str, tuple[set[str], set[tuple[int, int]]]] = {}
    for build in builds:
        name = build.get("round", "")
        devices, releases = rounds.pop(name, (set(), set()))
        devices.add(build["device"])
        if build.get("release"):
            releases.add(release_number(build["release"]))
        rounds[name] = (devices, releases)
    tests = [name for name, (_, releases) in rounds.items() if not releases]
    complete = [name for name in tests if rounds[name][0] >= members]
    numbers = sorted({number for _, releases in rounds.values() for number in releases}, reverse=True)
    newest: dict[int, tuple[int, int]] = {}
    for number in numbers:
        newest.setdefault(number[0], number)
    wanted = set(list(newest.values())[:KEEP_MAJORS])
    wanted.update([number for number in numbers if number[0] == numbers[0][0]][:KEEP_CURRENT])
    released = [name for name, (_, releases) in rounds.items() if releases & wanted]
    return {*tests[-KEEP_TEST_ROUNDS:], *complete[-1:], *released, *list(rounds)[-1:]}


def read_catalog(repo: Path) -> dict:
    path = repo / CATALOG_FILE
    return json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {"builds": []}


def dropped_builds(builds: list[dict], members: set[str]) -> list[dict]:
    series = [build for build in builds if build.get("device") in members]
    kept = kept_rounds(series, members)
    return [build for build in series if build.get("round", "") not in kept]


def write_catalog(repo: Path, catalog: dict, builds: list[dict], dropped: list[dict]) -> None:
    for build in dropped:
        earlier = str(build.get("id") or "")
        if re.fullmatch(r"[0-9a-f]{8}", earlier) and (repo / earlier).is_dir():
            shutil.rmtree(repo / earlier)
    catalog["builds"] = [build for build in builds if build not in dropped]
    updates = [
        {key: build[key] for key in UPDATE_FIELDS if key in build}
        for build in catalog["builds"]
        if "image" in build and build.get("verified")
    ]
    updates.sort(key=lambda build: build.get("published", 0))
    for name, content in ((CATALOG_FILE, catalog), (UPDATES_FILE, {"builds": updates})):
        (repo / name).write_text(json.dumps(content, indent=1) + "\n", encoding="utf-8", newline="\n")


def release(repo: Path, number: str, name: str, members: set[str]) -> list[dict]:
    wanted = release_number(number)
    catalog = read_catalog(repo)
    builds = catalog["builds"]
    series = [build for build in builds if build.get("device") in members]
    given = [build["release"] for build in series if build.get("release")]
    newest = max(given, key=release_number, default=None)
    if newest is not None and wanted <= release_number(newest):
        raise ValueError(f"release {number} is not above the newest one, {newest}")
    of_round = [build for build in series if build.get("round") == name]
    chosen = {build["device"]: build for build in of_round}
    if missing := members - set(chosen):
        raise ValueError(f"round {name} lacks {', '.join(sorted(missing))}")
    if any(build.get("release") for build in of_round):
        raise ValueError(f"round {name} is released already")
    for device, build in sorted(chosen.items()):
        if not build.get("verified"):
            raise ValueError(f"{device} {build['id']}: the package check has findings or did not run")
        if "image" not in build or not (repo / build["id"] / "Packages").is_file():
            raise ValueError(f"{device} {build['id']}: no image or no packages")
    current = [build["published"] for build in series if build.get("release") == newest and newest]
    if min(build["published"] for build in chosen.values()) <= max(current, default=-1):
        raise ValueError(f"round {name} is not newer than release {newest}")
    for build in chosen.values():
        build["release"] = number
    write_catalog(repo, catalog, builds, dropped_builds(builds, members))
    return [chosen[device] for device in sorted(chosen)]


def withdraw(repo: Path, number: str, members: set[str]) -> list[dict]:
    catalog = read_catalog(repo)
    builds = catalog["builds"]
    marked = [build for build in builds if build.get("device") in members and build.get("release") == number]
    if not marked:
        raise ValueError(f"no release {number}")
    for build in marked:
        del build["release"]
    write_catalog(repo, catalog, builds, [])
    return marked


def check_images(builds: list[dict]) -> None:
    for build in builds:
        image = build["image"]
        request = urllib.request.Request(image["url"], method="HEAD")
        with urllib.request.urlopen(request, timeout=30) as answer:
            size = int(answer.headers.get("Content-Length") or 0)
        if size != image["size"]:
            raise ValueError(f"{build['id']}: {image['url']} has {size} bytes, not {image['size']}")


def round_lines(repo: Path, members: set[str]) -> list[str]:
    rounds: dict[str, list[dict]] = {}
    for build in read_catalog(repo)["builds"]:
        if build.get("device") in members:
            name = build.get("round", "")
            rounds[name] = [*rounds.pop(name, []), build]
    lines = []
    for name, builds in rounds.items():
        state = "complete" if {build["device"] for build in builds} >= members else "partial"
        lines.append(f"{name or '(before the rounds)'}  {state}")
        lines += [
            f"  {build['device']}  {build['id']}  {build['date']}"
            f"  {'checked' if build.get('verified') else 'not checked'}"
            f"  {'release ' + build['release'] if build.get('release') else 'test'}"
            for build in builds
        ]
    return lines


def publish(
    ipks: list[Path],
    repo: Path,
    board: str,
    device: str,
    version: str,
    key_text: str = "",
    build_round: dict | None = None,
) -> str:
    if not ipks:
        raise ValueError("no .ipk files")
    if build_round is not None and device not in build_round["members"]:
        raise ValueError(f"{device} is no member of its round")
    found = []
    for ipk in sorted(ipks):
        data = ipk.read_bytes()
        found.append((ipk, data, control_fields(data)))
    abis = {fields.get("ESPHome-ABI", "") for _, _, fields in found}
    if len(abis) != 1 or not next(iter(abis)).isdigit():
        raise ValueError("the packages do not carry one firmware id (ESPHome-ABI)")
    firmware_id = f"{int(found[0][2]['ESPHome-ABI']):08x}"
    catalog = read_catalog(repo)
    entry = {
        "id": firmware_id,
        "board": board,
        "device": device,
        "version": version,
        "date": datetime.date.today().isoformat(),
        "published": int(time.time()),
        "architecture": found[0][2].get("Architecture", ""),
    }
    builds = []
    for build in catalog.get("builds", []):
        if build.get("id") != firmware_id:
            builds.append(build)
        else:
            entry.update({key: build[key] for key in KEPT_MARKS if key in build})
    if build_round is not None:
        entry.update({key: build_round[key] for key in BUILD_MARKS if key in build_round})
    entry["packages"] = [fields["Package"] for _, _, fields in found]
    builds.append(entry)
    if build_round is None:
        dropped = [
            build for build in builds[:-1]
            if build.get("device") == device and "round" not in build and not build.get("release")
        ]
    else:
        dropped = dropped_builds(builds, set(build_round["members"]))
    target = repo / firmware_id
    if target.exists():
        shutil.rmtree(target)
    target.mkdir(parents=True)
    paragraphs = []
    for ipk, data, fields in found:
        (target / ipk.name).write_bytes(data)
        paragraphs.append(paragraph(fields, ipk.name, data))
    index = "\n".join(paragraphs).encode("utf-8")
    (target / "Packages").write_bytes(index)
    with gzip.GzipFile(target / "Packages.gz", "wb", mtime=0) as out:
        out.write(index)
    if key_text.strip():
        (target / "Packages.sig").write_bytes(sign(index, key_text))
        (repo / "signing.pub").write_bytes(public_key_file(key_text))
    write_catalog(repo, catalog, builds, dropped)
    return firmware_id


def build_packages(build_path: Path) -> list[Path]:
    folder = build_path / "build" / "packages"
    if not folder.is_dir():
        return []
    sources = [build_path / "src" / "main.cpp", *sorted((build_path / "component_libs").glob("*abi*"))]
    texts = (source.read_text(encoding="utf-8", errors="replace") for source in sources if source.is_file())
    match = next((found for found in map(FIRMWARE_ID.search, texts) if found is not None), None)
    if match is None:
        return []
    wanted = match.group(1)
    return [ipk for ipk in sorted(folder.glob("*.ipk")) if control_fields(ipk.read_bytes()).get("ESPHome-ABI") == wanted]


def enabled() -> bool:
    return (SETUP_DIR / REPOSITORY_FILE).is_file() and (SETUP_DIR / DEPLOY_KEY_FILE).is_file()


class GitError(subprocess.CalledProcessError):
    def __str__(self) -> str:
        return f"git {self.cmd[1]}: {(self.stderr or '').strip() or f'exit status {self.returncode}'}"


def _git(*args: str, cwd: Path | None = None) -> str:
    env = {
        **os.environ,
        "GIT_SSH_COMMAND": f"ssh -i {SETUP_DIR / DEPLOY_KEY_FILE} -o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new",
    }
    done = subprocess.run(
        ["git", *args], cwd=cwd, env=env, check=False, capture_output=True, text=True, timeout=GIT_TIMEOUT
    )
    if done.returncode != 0:
        raise GitError(done.returncode, done.args, done.stdout, done.stderr)
    return done.stdout


@contextmanager
def clone_locked() -> Iterator[None]:
    with (SETUP_DIR / LOCK_FILE).open("w", encoding="ascii") as lock:
        end = time.monotonic() + LOCK_TIMEOUT
        while fcntl is not None:
            try:
                fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() > end:
                    raise TimeoutError("another publish still runs on this machine") from None
                time.sleep(1)
        yield


def change_repository(change: Callable[[Path], tuple[T, str | None]]) -> T:
    clone = SETUP_DIR / CLONE_DIR
    with clone_locked():
        if not (clone / ".git").is_dir():
            url = (SETUP_DIR / REPOSITORY_FILE).read_text(encoding="utf-8").strip()
            _git("clone", "--quiet", url, str(clone))
        tries = PUSH_TRIES
        while True:
            _git("fetch", "--quiet", cwd=clone)
            _git("reset", "--quiet", "--hard", "@{upstream}", cwd=clone)
            _git("clean", "--quiet", "--force", "-d", cwd=clone)
            result, message = change(clone)
            if message is None:
                return result
            try:
                push_clone(clone, message)
                return result
            except GitError as err:
                tries -= 1
                if not tries:
                    raise
                _LOGGER.warning("Push of '%s' failed, once more: %s", message, err)


def push_clone(clone: Path, message: str) -> None:
    _git("add", "-A", cwd=clone)
    if not _git("status", "--porcelain", cwd=clone):
        return
    _git(
        "-c", "user.name=esphome-packages", "-c", "user.email=esphome-packages@localhost",
        "commit", "--quiet", "-m", message,
        cwd=clone,
    )
    _git("push", "--quiet", "origin", "HEAD", cwd=clone)


def publish_storage(storage_path: Path, build_round: dict | None = None) -> str | None:
    if not enabled():
        return None
    storage = json.loads(storage_path.read_text(encoding="utf-8"))
    build_path = Path(storage.get("build_path") or "")
    ipks = build_packages(build_path)
    if not ipks:
        return None
    key_file = SETUP_DIR / SIGNING_KEY_FILE
    key_text = key_file.read_text(encoding="ascii") if key_file.is_file() else ""
    device = str(storage.get("name") or storage_path.stem)

    def add(clone: Path) -> tuple[str, str]:
        firmware_id = publish(
            ipks,
            clone,
            str(storage.get("esp_platform") or "").lower(),
            device,
            str(storage.get("esphome_version") or ""),
            key_text,
            build_round,
        )
        return firmware_id, f"{device}: firmware {firmware_id}"

    firmware_id = change_repository(add)
    _LOGGER.info("Packages of %s published as firmware %s", device, firmware_id)
    return firmware_id


def release_command(args: argparse.Namespace) -> list[str]:
    members = set(args.member)

    def mark(clone: Path) -> tuple[list[str], str | None]:
        if args.command == "rounds":
            return round_lines(clone, members), None
        if args.command == "withdraw":
            marked = withdraw(clone, args.number, members)
        else:
            marked = release(clone, args.number, args.round, members)
            check_images(marked)
        ids = ", ".join(f"{build['device']} {build['id']}" for build in marked)
        if not args.yes:
            return [f"{args.command} {args.number} would mark: {ids}", "nothing changed; with --yes it is done"], None
        return [f"{args.command} {args.number}: {ids}"], f"{args.command} {args.number}: {ids}"

    return change_repository(mark)


def main() -> int:
    parser = argparse.ArgumentParser(prog="package_publish")
    sub = parser.add_subparsers(dest="command", required=True)
    keys = sub.add_parser("keygen")
    keys.add_argument("--out", type=Path, required=True)
    pub = sub.add_parser("publish")
    pub.add_argument("--packages", type=Path, required=True)
    pub.add_argument("--repo", type=Path, required=True)
    pub.add_argument("--board", required=True)
    pub.add_argument("--device", required=True)
    pub.add_argument("--version", required=True)
    shown = sub.add_parser("rounds")
    marked = sub.add_parser("release")
    marked.add_argument("--round", required=True)
    unmarked = sub.add_parser("withdraw")
    for command in (marked, unmarked):
        command.add_argument("number")
        command.add_argument("--yes", action="store_true")
    for command in (shown, marked, unmarked):
        command.add_argument("--member", action="append", required=True)
    args = parser.parse_args()
    if args.command == "keygen":
        print(keygen(args.out))
        return 0
    if args.command != "publish":
        try:
            print("\n".join(release_command(args)))
        except PUBLISH_ERRORS as err:
            print(err, file=sys.stderr)
            return 1
        return 0
    print(
        publish(
            sorted(args.packages.glob("*.ipk")),
            args.repo,
            args.board,
            args.device,
            args.version,
            os.environ.get(SIGNING_KEY_ENV, ""),
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
