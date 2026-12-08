# SPDX-FileCopyrightText: 2026 Caution SEZC
# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial
"""Offline closure guards. Cargo is stubbed, with no Docker or cloud calls."""
import hashlib
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]

# Measured inputs retained byte-for-byte across the standalone extraction.
# Updating one intentionally requires reproduction qualification, not just a new hash.
INPUTS = {
    "containerfiles/Containerfile.bootproof": "3061c7d379dc04bfc59b7cb7050ced3fe905bdbeebe1730c865c87b39004d71b",
    "containerfiles/Containerfile.init": "1e352bdf6e26117555e16dd347721ba4075fec3fc6dedefcd4457d958871aa79",
    "containerfiles/Containerfile.locksmith": "70e85979d871143ff9ff5d6385383812b758532021085b8b3be487c78ac97267",
    "containerfiles/Containerfile.steve": "3d545d84084f858f901cf523af17225f886d3912c11e72c11f60277894e65726",
    "containerfiles/Containerfile.tap-framer": "d565c0919e073b19918a40afbefb120727ec3ffc3f447928dad4f9ce22b6205c",
    "templates/caddy-certfp.sh": "616bd5640c61b519af3f6452d100ef0d34175ea470d3f74888842f5c48cb0e88",
    "templates/Containerfile.eif": "90b902184b23000baf0c29efe60b9872896c05c6a4d779fd8e16cbc7d38d1aa2",
    "templates/run.sh.template": "2853c2c1e0c97763e81deab7b1aa7a1082766aaa1c823228be425f48d0188c0a",
    "src/tap-framer/host.sha256": "0f01bc4025d585848af78732bb1bd6d68fa19d7477801e2dedf94ccf1badd6a0",
    "src/tap-framer/Cargo.toml": "fc7e5d1f1124fce1cb67864fc8cee752d1e78a0a2e2b5cb384af3c832172e535",
    "src/tap-framer/Cargo.lock": "dfb3a46b120b95e72a129b462879421d9bc5adc2e0a1feddef2e64aa186c7206",
    "src/tap-framer/src/main.rs": "e9ed76a7b5daf7feaaafb3301dee8067ac60e0dc10f05efe15d44b8332d35ac7",
    "src/tap-framer/src/vsock.rs": "2c416033e3b1c56b6b13ec28a62e14bbd9b673ac0d91d7a2554e54f82ba75126",
}

LICENSE_TEXTS = {
    "LICENSES/AGPL-3.0-only.txt": "432d251a78dbc966e6add13f9f3b40a53daca222208e50cb514cfc77e7d85af6",
    "LICENSES/LicenseRef-Commercial.txt": "48be5fd455eda832c6c4bbb4ba09b56856deba8a3e9055aa8b17a95a611dc942",
}


def within(root, path):
    try:
        path.resolve().relative_to(root.resolve())
        return True
    except ValueError:
        return False


def assert_includes_local(test, root):
    pattern = re.compile(r'include(?:_str|_bytes)?!\s*\(\s*"([^"\n]+)"')
    for directory in (root / "src", root / "tests"):
        for source in directory.rglob("*.rs"):
            for relative in pattern.findall(source.read_text()):
                target = source.parent / relative
                test.assertTrue(within(root, target), str(target))
                test.assertTrue(target.is_file(), str(target))


class StandaloneContracts(unittest.TestCase):
    def test_manifest_has_no_workspace_inheritance_or_parent_dependencies(self):
        manifest = (ROOT / "Cargo.toml").read_text()
        self.assertNotRegex(manifest, r'workspace\s*=\s*true')
        for path in re.findall(r'path\s*=\s*"([^"\n]+)"', manifest):
            self.assertTrue(within(ROOT, ROOT / path), path)
            self.assertTrue((ROOT / path).exists(), path)
        self.assertIn('license-file = "LICENSE"', manifest)

    def test_embedded_inputs_are_local_and_present(self):
        assert_includes_local(self, ROOT)

    def test_historical_measured_inputs_are_unchanged(self):
        for name, digest in INPUTS.items():
            with self.subTest(path=name):
                self.assertEqual(hashlib.sha256((ROOT / name).read_bytes()).hexdigest(), digest)

    def test_layout_license_and_lockfile_are_bundled(self):
        self.assertEqual((ROOT / "builder-layout-v1").read_bytes(), b"1\n")
        self.assertIn("AGPL-3.0", (ROOT / "LICENSE").read_text())
        lock = (ROOT / "Cargo.lock").read_text()
        self.assertIn('name = "enclave-builder"', lock)
        for private in ("api", "cli", "gateway", "email-service", "metering", "caution-admin"):
            self.assertNotIn('name = "' + private + '"', lock)

    def test_complete_license_texts_match_the_root_license_bytes(self):
        for name, digest in LICENSE_TEXTS.items():
            with self.subTest(path=name):
                self.assertEqual(hashlib.sha256((ROOT / name).read_bytes()).hexdigest(), digest)

    def test_checker_uses_symlinked_tmpdir_with_trailing_slash(self):
        with tempfile.TemporaryDirectory(prefix="builder-scratch-") as directory:
            fixture = Path(directory)
            builder = fixture / "builder"
            tests = builder / "tests"
            tests.mkdir(parents=True)
            shutil.copyfile(ROOT / "tests/check-standalone.sh", tests / "check-standalone.sh")
            (tests / "test_standalone.py").write_text("raise SystemExit(0)\n")
            (builder / "Cargo.toml").write_text('[package]\nname = "fixture"\n')
            scratch = fixture / "physical"
            scratch.mkdir()
            link = fixture / "symlink"
            link.symlink_to(scratch, target_is_directory=True)
            ignored = fixture / "ignored-scratch"
            ignored.mkdir()
            binaries = fixture / "bin"
            binaries.mkdir()
            cargo = binaries / "cargo"
            cargo.write_text(
                '#!/bin/sh\nset -eu\n'
                'printf "%s\\n" "$*" >> "$CARGO_STUB_LOG"\n'
                'if [ "$1" = locate-project ]; then\n'
                '    printf "%s/Cargo.toml\\n" "$(pwd -P)"\n'
                'fi\n'
            )
            cargo.chmod(0o755)
            log = fixture / "cargo.log"
            environment = {
                "PATH": str(binaries) + os.pathsep + os.defpath,
                "HOME": str(fixture),
                "TMPDIR": str(link) + os.sep,
                "UNRELATED_SCRATCH_DIR": str(ignored),
                "CARGO_STUB_LOG": str(log),
            }
            result = subprocess.run(
                ["bash", str(tests / "check-standalone.sh")],
                cwd=builder, env=environment, capture_output=True, text=True, timeout=15,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            expected = [
                "locate-project --workspace --message-format plain",
                "clippy --locked --all-targets --all-features -- -D warnings",
                "test --locked --all-features",
                "build --locked --all-features --bins",
            ]
            if sys.platform.startswith("linux"):
                expected.extend([
                    "clippy --locked --manifest-path src/tap-framer/Cargo.toml --all-targets -- -D warnings",
                    "test --locked --manifest-path src/tap-framer/Cargo.toml",
                ])
            self.assertEqual(log.read_text().splitlines(), expected)
            self.assertEqual(list(scratch.iterdir()), [])
            self.assertEqual(list(ignored.iterdir()), [])

    def test_standalone_git_ignores_root_and_nested_generated_targets(self):
        with tempfile.TemporaryDirectory(prefix="builder-git-") as directory:
            fixture = Path(directory)
            shutil.copyfile(ROOT / ".gitignore", fixture / ".gitignore")
            paths = ["target/debug/enclave-builder", "src/tap-framer/target/debug/tap-framer"]
            source = "src/tap-framer/Cargo.toml"
            for name in [*paths, source]:
                target = fixture / name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(b"fixture\n")
            environment = {
                "PATH": os.defpath,
                "HOME": str(fixture),
                "GIT_CONFIG_NOSYSTEM": "1",
                "GIT_CONFIG_SYSTEM": os.devnull,
                "GIT_CONFIG_GLOBAL": os.devnull,
                "GIT_CONFIG_COUNT": "0",
            }
            git = ["git", "-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false",
                   "-c", "core.hooksPath=" + os.devnull]
            subprocess.run(git + ["init", "--quiet"], cwd=fixture, env=environment,
                           check=True, capture_output=True, timeout=10)
            result = subprocess.run(
                git + ["check-ignore", "--stdin"], input="\n".join([*paths, source]) + "\n",
                cwd=fixture, env=environment, check=True, capture_output=True, text=True, timeout=10,
            )
            self.assertEqual(result.stdout.splitlines(), paths)

    def test_copy_without_platform_contains_the_complete_static_closure(self):
        with tempfile.TemporaryDirectory(prefix="builder-closure-") as directory:
            destination = Path(directory) / "builder"
            shutil.copytree(ROOT, destination, symlinks=True,
                            ignore=shutil.ignore_patterns("target", ".git", "__pycache__"))
            for path in destination.rglob("*"):
                if path.is_symlink():
                    self.assertTrue(within(destination, path), str(path))
                    self.assertTrue(path.exists(), str(path))
            assert_includes_local(self, destination)
            self.assertTrue((destination / "src/bin/remote-build-helper.rs").is_file())
            self.assertTrue((destination / "src/bin/prepare-components.rs").is_file())
            self.assertFalse((destination.parent / "Cargo.toml").exists())
            for name in {**INPUTS, **LICENSE_TEXTS}:
                self.assertTrue((destination / name).is_file(), name)

    def test_source_closure_guard_rejects_escape_and_missing_include(self):
        with tempfile.TemporaryDirectory(prefix="builder-negative-") as directory:
            root = Path(directory) / "builder"
            (root / "src").mkdir(parents=True)
            source = root / "src/lib.rs"
            source.write_text('const BAD: &str = include_str!("../../platform/secret");')
            with self.assertRaises(AssertionError):
                assert_includes_local(self, root)
            source.write_text('const BAD: &str = include_str!("missing.txt");')
            with self.assertRaises(AssertionError):
                assert_includes_local(self, root)


if __name__ == "__main__":
    unittest.main()
