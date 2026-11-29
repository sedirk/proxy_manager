"""Build and check the FlowDesk Windows x64 user-mode library."""

import argparse
import hashlib
import os
from pathlib import Path, PurePosixPath
import shutil
import subprocess
import tempfile
import urllib.request
import zipfile
import zlib


HERE = Path(__file__).resolve().parent
DEFAULT_STAGE = HERE.parents[1] / "artifacts/process-routing/vendor-build"
PROXIFYRE = "c1757d8e60e8a85e526a638026a05e97d167e03a"
NDISAPI = "fc03ee7b42775cf3b109edd71d291fde0577c8ae"
GSL = "2828399820ef4928cc89b65605dca5dc68efca6e"
BOOST_URL = "https://api.nuget.org/v3-flatcontainer/boost/1.87.0/boost.1.87.0.nupkg"
BOOST_SHA256 = "b1ac363eab8223e8331e6bacb0d6bfaa40fa81a3d4a77878fd69db9608112d78"
PATCH = HERE / "proxifyre-2.7.0-flowdesk.patch"


def git(directory, *args, env=None, check=True):
    return subprocess.run(
        ["git", "-C", directory, *args], check=check, env=env,
        stdout=subprocess.PIPE, stderr=None,
    )


def ensure_clone(directory, url, tag, commit, offline, options):
    if not directory.exists():
        if offline:
            raise RuntimeError(f"Missing pinned source checkout at {directory}")
        git(directory.parent, *options, "clone", "--depth=1", "--branch", tag, url, directory)
    head = git(directory, "rev-parse", "HEAD").stdout.decode().strip()
    if head != commit:
        raise RuntimeError(f"Expected {commit} at {directory}, found {head}")


def check_patched_source(source):
    # The temporary index represents exactly HEAD + the released patch. A working
    # tree with unrelated tracked edits must never be accepted for distribution.
    with tempfile.TemporaryDirectory() as temporary:
        env = dict(os.environ, GIT_INDEX_FILE=str(Path(temporary) / "index"))
        git(source, "read-tree", "HEAD", env=env)
        git(source, "apply", "--cached", PATCH, env=env)
        if git(source, "diff", "--quiet", "--", env=env, check=False).returncode:
            # A pristine clone is the only existing tree we will modify.
            git(source, "diff", "--quiet", "HEAD", "--")
            git(source, "apply", PATCH)
        git(source, "diff", "--quiet", "--", env=env)
        extra = git(source, "ls-files", "--others", "--exclude-standard", env=env).stdout
        if extra:
            raise RuntimeError(f"Untracked source files in {source}. Use a fresh staging directory.")


def ensure_git_sources(stage, offline, proxy):
    options = ["-c", f"http.proxy={proxy}"] if proxy else []
    source, gsl = stage / "proxifyre", stage / "gsl"
    ensure_clone(source, "https://github.com/wiresock/proxifyre.git", "v2.7.0", PROXIFYRE, offline, options)
    ndis = source / "external/ndisapi"
    if not (ndis / ".git").exists():
        if offline:
            raise RuntimeError(f"Missing pinned ndisapi submodule in {ndis}")
        git(source, *options, "submodule", "update", "--init", "--depth=1", "external/ndisapi")
    if git(ndis, "rev-parse", "HEAD").stdout.decode().strip() != NDISAPI:
        raise RuntimeError("Unexpected ndisapi commit")
    ensure_clone(gsl, "https://github.com/microsoft/GSL.git", "v4.2.0", GSL, offline, options)
    for dep in (ndis, gsl):
        if git(dep, "status", "--porcelain").stdout:
            raise RuntimeError(f"Changes in pinned dependency {dep}")
    check_patched_source(source)
    return source, gsl


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def boost_headers(stage, offline, proxy):
    archive = stage / "boost.1.87.0.nupkg"
    if not archive.is_file():
        if offline:
            raise RuntimeError(f"Missing {archive}")
        proxies = urllib.request.ProxyHandler({scheme: proxy for scheme in ("https", "http")}) if proxy else urllib.request.ProxyHandler()
        opener = urllib.request.build_opener(proxies)
        with tempfile.TemporaryDirectory(dir=stage) as temp:
            pending = Path(temp) / archive.name
            with opener.open(BOOST_URL, timeout=90) as response, pending.open("wb") as output:
                shutil.copyfileobj(response, output)
            if sha256(pending) != BOOST_SHA256:
                raise RuntimeError("Downloaded Boost package has an unexpected SHA-256")
            pending.replace(archive)
    if sha256(archive) != BOOST_SHA256:
        raise RuntimeError(f"Unexpected SHA-256 for {archive}")
    include = stage / "boost/lib/native/include"
    with zipfile.ZipFile(archive) as package:
        for entry in package.infolist():
            prefix = "lib/native/include/"
            if not entry.filename.startswith(prefix) or entry.is_dir():
                continue
            member = PurePosixPath(entry.filename[len(prefix):])
            if member.is_absolute() or ".." in member.parts:
                raise RuntimeError("Invalid header path")
            target = include.joinpath(*member.parts)
            if target.is_file() and zlib.crc32(target.read_bytes()) == entry.CRC:
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            with package.open(entry) as source, target.open("wb") as output:
                shutil.copyfileobj(source, output)
    return include


def find_msbuild(override):
    if override:
        return override.resolve(strict=True)
    vswhere = Path(os.environ["ProgramFiles(x86)"]) / "Microsoft Visual Studio/Installer/vswhere.exe"
    paths = subprocess.check_output([
        vswhere, "-latest", "-products", "*", "-version", "[17.0,18.0)",
        "-requires", "Microsoft.Component.MSBuild", "Microsoft.VisualStudio.Component.VC.CLI.Support",
        "-find", r"MSBuild\Current\Bin\MSBuild.exe",
    ], encoding="utf-8").splitlines()
    if not paths:
        raise RuntimeError("Install Visual Studio 2022 C++/CLI x64 build support or pass --msbuild PATH.")
    return Path(paths[0])


def corresponding_source(stage, source, gsl, destination):
    candidate = destination.resolve()
    candidate.parent.mkdir(parents=True, exist_ok=True)
    # Only known source files, the verified public header package, and notices.
    # Never package local Git metadata, other artifacts, sessions or generated binaries.
    with tempfile.TemporaryDirectory(dir=candidate.parent) as temp:
        pending = Path(temp) / "source.zip"
        with zipfile.ZipFile(pending, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as archive:
            for directory in (source, source / "external/ndisapi", gsl):
                paths = {Path(os.fsdecode(item)) for item in git(directory, "ls-files", "-z").stdout.split(b"\0") if item}
                if directory == source:
                    paths.add(Path("netlib/src/proxy/flowdesk_capture_policy.h"))
                for name in sorted(paths):
                    file = directory / name
                    if file.is_file():
                        archive.write(file, file.relative_to(stage))
            archive.write(stage / "boost.1.87.0.nupkg", "boost.1.87.0.nupkg")
            for file in (PATCH, Path(__file__), HERE / "check-policy.cpp", HERE / "check-policy.vcxproj",
                         HERE / "README.md", *sorted((HERE / "licenses").glob("*.txt"))):
                archive.write(file, "native/vendor/" + file.relative_to(HERE).as_posix())
        pending.replace(candidate)
    print(f"{candidate}\nSHA256 {sha256(candidate)}")


def build(stage, source, gsl, boost, msbuild, sdk):
    common = ["-nologo", "-v:minimal", "-t:Build", "-p:Configuration=Release", "-p:Platform=x64",
              "-p:RunCodeAnalysis=false", f"-p:WindowsTargetPlatformVersion={sdk}"]
    # Include paths and encoding apply only to compiler children of this invocation.
    env = dict(os.environ, CL=f'/utf-8 /I"{gsl / "include"}" /I"{boost}"')
    solution = f"-p:SolutionDir={source}\\"
    for project in ("ndisapi.lib/ndisapilib.vcxproj", "socksify/socksify.vcxproj"):
        subprocess.run([msbuild, source / project, *common, solution], cwd=source, env=env, check=True)
    verification = stage / "verification"
    subprocess.run([msbuild, HERE / "check-policy.vcxproj", *common, f"-p:PatchedSource={source}",
                    f"-p:VerificationDir={verification}"], env=env, check=True)
    subprocess.run([verification / "check-policy.exe"], check=True)
    library = source / "bin/dll/x64/Release/socksify.dll"
    # Inspect metadata only. Do not instantiate Socksifier or open a driver.
    framework_ps = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
    inspect = (
        "$ErrorActionPreference='Stop'; "
        "$a=[Reflection.Assembly]::ReflectionOnlyLoadFrom($env:FLOWDESK_INSPECT_LIBRARY); "
        "$t=$a.GetType('Socksifier.Socksifier',$true); "
        "if ($a.GetName().ProcessorArchitecture -ne 'Amd64' -or "
        "$a.GetName().Version -ne [Version]'2.7.0.0' -or "
        "$t.GetField('FlowDeskRoutingAbi').GetRawConstantValue() -ne 1) {exit 1}"
    )
    subprocess.run([framework_ps, "-NoProfile", "-NonInteractive", "-Command", inspect], check=True,
                   env=dict(env, FLOWDESK_INSPECT_LIBRARY=str(library)))
    print(f"{library}\nSHA256 {sha256(library)}")


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--stage", type=Path, default=DEFAULT_STAGE)
    cli.add_argument("--msbuild", type=Path)
    cli.add_argument("--sdk", default="10.0.22621.0")
    cli.add_argument("--proxy", help="Optional download proxy URL for this invocation")
    cli.add_argument("--offline", action="store_true", help="Use already-staged input sources")
    cli.add_argument("--snapshot", action="store_true", help="Build an extracted corresponding-source archive")
    cli.add_argument("--source-zip", type=Path, help="Write the verified corresponding sources for distribution")
    args = cli.parse_args()
    if args.snapshot and args.source_zip:
        cli.error("Create release source archives from a verified Git checkout.")
    stage = args.stage.resolve()
    stage.mkdir(parents=True, exist_ok=True)
    if args.snapshot:
        # Published snapshots contain the patched sources and matching dependency
        # checkouts without Git metadata. Verify the archive against its release digest.
        source, gsl = stage / "proxifyre", stage / "gsl"
    else:
        source, gsl = ensure_git_sources(stage, args.offline, args.proxy)
    include = boost_headers(stage, args.offline or args.snapshot, args.proxy)
    build(stage, source, gsl, include, find_msbuild(args.msbuild), args.sdk)
    if args.source_zip:
        corresponding_source(stage, source, gsl, args.source_zip)


if __name__ == "__main__":
    main()
