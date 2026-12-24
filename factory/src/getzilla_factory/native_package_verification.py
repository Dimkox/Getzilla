"""One fixed, externally checked recovery package scenario on a pinned base.

This is not a general Python package runner. Only the exact previously observed
source tree and a closed UTC normalization mutation are in scope. Candidate
imports, globals and dependencies cannot be rewritten to spoof observations.
"""
import ast
import json
from hashlib import sha256

from .contracts import ContractError

BASE_SHA = 'd085c48e9da2d7566d3a5c1f9e448108946b53b2'
BASE_TREE = '4ffa99bb345195d33f78a681a0ea4196fb4105d6'
SOURCE_PATH = 'factory/src/getzilla_factory/recovery.py'
SOURCE_DIGEST = '1a30a2d3f19555756288da304397433fa30e45a1734093c2b90839b38b6a4d5f'
TEST_PATH = 'factory/tests/test_recovery.py'
MODULE = 'getzilla_factory.recovery'
FUNCTION = 'fold_cursor_order'
STATEMENT_DIGEST = 'b11f14a06d68c80c1b9caf60d167150e5c1727d18e6563857ae5ff5de17c5884'


def is_package_probe(probe):
    return (probe.module, probe.function) == (MODULE, FUNCTION)


def check_requirement(probe, requirement_key, record):
    if not is_package_probe(probe):
        return
    if (requirement_key != 'acceptance_criterion:AC-001'
            or type(record) is not dict or type(record.get('statement')) is not str
            or sha256(record['statement'].encode()).hexdigest() != STATEMENT_DIGEST):
        raise ContractError('native_package_requirement_unqualified')
    # The original published criterion implies both true. An independently
    # approved holdout varies arguments, not the meaning of this AC.
    expected = json.loads(probe.expected_json)
    if (type(expected) is not dict or set(expected) != {'ordered', 'page_accepts_latest'}
            or expected['ordered'] is not True or expected['page_accepts_latest'] is not True):
        raise ContractError('native_package_requirement_unqualified')


def allowed_recovery_source(baseline, candidate):
    """Only an unchanged base or a closed AST UTC normalization at the cursor boundary."""
    try:
        base_tree = ast.parse(baseline)
        candidate_tree = ast.parse(candidate)
    except (SyntaxError, ValueError, UnicodeError, RecursionError):
        return False
    candidate_ast = ast.dump(candidate_tree, include_attributes=False)
    if candidate_ast == ast.dump(base_tree, include_attributes=False):
        return True
    for name, expression in (('UTC', 'UTC'), ('timezone', 'timezone.utc')):
        tree = ast.parse(baseline)
        imports = [n for n in tree.body if type(n) is ast.ImportFrom and n.module == 'datetime'
                   and n.level == 0 and [item.name for item in n.names] == ['datetime']]
        classes = [n for n in tree.body if type(n) is ast.ClassDef and n.name == 'ExecutionRecoveryCursor']
        if len(imports) != 1 or len(classes) != 1:
            return False
        methods = [n for n in classes[0].body if type(n) is ast.FunctionDef and n.name == '__post_init__']
        if len(methods) != 1:
            return False
        imports[0].names.append(ast.alias(name=name))
        methods[0].body.extend(ast.parse(
            f'object.__setattr__(self, "updated_at", self.updated_at.astimezone({expression}))').body)
        if candidate_ast == ast.dump(tree, include_attributes=False):
            return True
    return False


def source_for_commit(repo, base, commit, checked):
    """Observe exact Git tree/diff and then qualify the only executable source mutation."""
    if (base != BASE_SHA or checked(repo, 'rev-parse', '--verify', base + '^{tree}').decode().strip() != BASE_TREE):
        raise ContractError('native_package_base_unqualified')
    paths = checked(repo, 'diff', '--name-only', '--no-renames', '-z', base, commit, '--').split(b'\0')
    if paths[-1:] != [b''] or set(paths[:-1]) - {SOURCE_PATH.encode(), TEST_PATH.encode()}:
        raise ContractError('native_package_diff_unqualified')
    for path in (SOURCE_PATH, TEST_PATH):
        row = checked(repo, 'ls-tree', '-z', commit, '--', path)
        if not row.startswith(b'100644 blob ') or not row.endswith(b'\t' + path.encode() + b'\0'):
            raise ContractError('native_package_diff_unqualified')
    baseline = checked(repo, 'show', base + ':' + SOURCE_PATH)
    candidate = checked(repo, 'show', commit + ':' + SOURCE_PATH)
    if (len(candidate) > 131072 or sha256(baseline).hexdigest() != SOURCE_DIGEST
            or not allowed_recovery_source(baseline, candidate)):
        raise ContractError('native_package_diff_unqualified')
    return sha256(candidate).hexdigest()


# Literal verifier code supplied by the verifier, not by the candidate, tests,
# model, issue body or caller. Expected output is deliberately absent here.
DRIVER = r'''
import hashlib, json, sys
from datetime import datetime, timedelta, tzinfo
from pathlib import Path

root = Path.cwd().resolve()
package = root / 'factory/src/getzilla_factory'
source = package / 'recovery.py'
if (source.resolve(strict=True) != source or not source.is_file()
        or hashlib.sha256(source.read_bytes()).hexdigest() != sys.argv[1]):
    raise RuntimeError('package source changed')
arguments = json.loads(sys.argv[2])
if (type(arguments) is not list or len(arguments) != 8 or any(type(x) is not int for x in arguments)):
    raise ValueError('unsupported scenario')
year, month, day, hour, minute, offset, old_id, new_id = arguments
if (not 2000 <= year <= 2099 or not -12 <= offset <= 12 or not 1 <= new_id < old_id <= 999999):
    raise ValueError('unsupported scenario')
# -I -S -B removes user site, current directory, env-based injection. Only
# this exact pinned source package is added after loading trusted stdlib.
sys.path.insert(0, str(package.parent))
from getzilla_factory import recovery
if Path(recovery.__file__).resolve() != source:
    raise RuntimeError('unexpected package location')

class FoldOffset(tzinfo):
    def utcoffset(self, instant):
        return timedelta(hours=offset-instant.fold)
    def dst(self, instant):
        return timedelta(0)

zone = FoldOffset()
def candidate(number, fold):
    return recovery.ExecutionRecoveryCandidate(
        task_id=f'00000000-0000-0000-0000-{number:012d}',
        run_id=f'10000000-0000-0000-0000-{number:012d}',
        manifest_digest=f'{number:064x}', workspace_handle='workspace:'+f'{number:064x}',
        updated_at=datetime(year, month, day, hour, minute, tzinfo=zone, fold=fold))
older, newer = candidate(old_id, 0), candidate(new_id, 1)
ordered = older.cursor < newer.cursor
try:
    page = recovery.ExecutionRecoveryPage((older, newer), newer.cursor, False)
except ValueError:
    accepts_latest = False
else:
    accepts_latest = page.scanned_through == newer.cursor
sys.stdout.write(json.dumps({'value': {'ordered': ordered, 'page_accepts_latest': accepts_latest},
                            'arguments': arguments}, ensure_ascii=True, allow_nan=False, separators=(',', ':'))+'\n')
'''
