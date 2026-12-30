"""Admit the protected syntax frontends that the expanded source scanners execute.

Places the admitted Node binary and the pinned TypeScript parser where the
scanner binds them, then proves every frontend exactly as the scanner uses it.
The step runs as the runner user; root is used only to place the two files.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import shutil
import stat
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / '.getzilla'))

from getzilla.security_acquisition import provision_typescript  # noqa: E402
from getzilla.security_opengrep import TYPESCRIPT_COMPILER_PATH, syntax_check, syntax_frontend  # noqa: E402

NODE_VERSION = '24.22.2'
PARSER_DIRECTORY = TYPESCRIPT_COMPILER_PATH.parent
LANGUAGES = ('python', 'php', 'javascript', 'typescript')

parser = argparse.ArgumentParser(description='Admit protected syntax frontends for the expanded source scanners.')
parser.add_argument('--scratch', required=True, type=pathlib.Path,
                    help='directory for the pinned TypeScript download; it must not exist or must be empty')
args = parser.parse_args()


def digest(path: pathlib.Path) -> str:
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def admit_node() -> str:
    expected = (pathlib.Path(os.environ['RUNNER_TOOL_CACHE']).resolve(strict=True)
                / 'node' / NODE_VERSION / 'x64' / 'bin' / 'node')
    selected = pathlib.Path(shutil.which('node') or '').resolve(strict=True)
    if selected != expected or not selected.is_file():
        raise SystemExit('selected Node is outside its declared cache entry')
    if subprocess.check_output([str(selected), '--version'], encoding='utf-8').strip() != 'v' + NODE_VERSION:
        raise SystemExit('selected Node version differs')
    selected_digest = digest(selected)
    node = pathlib.Path('/usr/bin/node')
    subprocess.run(['sudo', '-n', 'install', '-T', '-m', '0755', '--', str(selected), str(node)], check=True)
    info = node.lstat()
    if (node.is_symlink() or not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o755
            or node.resolve(strict=True) != node or digest(node) != selected_digest):
        raise SystemExit('physical Node identity differs')
    if subprocess.check_output([str(node), '--version'], encoding='utf-8').strip() != 'v' + NODE_VERSION:
        raise SystemExit('physical Node version differs')
    return selected_digest


def admit_typescript() -> str:
    compiler = provision_typescript(args.scratch)
    subprocess.run(['sudo', '-n', 'install', '-d', '-m', '0755', '--', str(PARSER_DIRECTORY)], check=True)
    subprocess.run(['sudo', '-n', 'install', '-T', '-m', '0644', '--', str(compiler), str(TYPESCRIPT_COMPILER_PATH)],
                   check=True)
    return digest(TYPESCRIPT_COMPILER_PATH)


def main() -> None:
    record = {'node_version': NODE_VERSION, 'node_sha256': admit_node(),
              'typescript_sha256': admit_typescript(), 'frontends': {}}
    for language in LANGUAGES:
        with syntax_frontend(language) as frontend:
            record['frontends'][language] = {'grammar': frontend.grammar, 'digest': frontend.digest}
            if language == 'typescript':
                # Parse only: the thrown error must never execute.
                with tempfile.TemporaryDirectory() as directory:
                    syntax_check(frontend, b'export const value: number = 1; throw new Error("must not execute");',
                                 pathlib.Path(directory))
    print(json.dumps(record, sort_keys=True))


if __name__ == '__main__':
    main()
