"""Shared conservative prerequisites for source-only AST shortcuts."""
from __future__ import annotations

import ast
import keyword
from collections.abc import Callable
from typing import AbstractSet, NamedTuple
from functools import lru_cache
from .architecture import ArchitectureError


class Binding(NamedTuple):
    name: str
    node: ast.AST


_REFLECTIVE = {'__dict__', '__builtins__', '__class__', '__bases__', '__mro__', '__globals__',
              '__closure__', '__code__', '__func__', '__getattribute__', '__setattr__', '__delattr__',
              '__import__', 'import_module', 'modules'}
_NAMESPACE_FUNCTIONS = {'globals', 'locals', 'vars', 'exec', 'eval', 'setattr', 'delattr', '__import__', '__builtins__'}
_NAMESPACE_FUNCTIONS |= {name for name in _REFLECTIVE if name.startswith('__')}


def binding_owner(node: ast.AST, parents: dict[ast.AST, ast.AST]) -> ast.AST | None:
    """Find a binding's lexical owner, including PEP 572 comprehension writes.

    Comprehension iteration targets are local, but a NamedExpr target skips
    enclosing comprehensions. A lambda still starts an independent scope.
    """
    named_expression = isinstance(parents.get(node), ast.NamedExpr)
    while node in parents:
        node = parents[node]
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            return node
        if not named_expression and isinstance(node, (ast.GeneratorExp, ast.ListComp, ast.SetComp, ast.DictComp)):
            return node
    return None


def literal_import_reads(tree: ast.AST, *, forbidden_imports: AbstractSet[str] = frozenset()
                         ) -> dict[ast.Attribute, tuple[str, str]]:
    """Recognize only an unshadowed, literal, immediate from-import equivalent.

    Recognition is syntax proof, not provenance proof. Consumers must resolve
    each returned module/member through their normal bounded import resolver.
    """
    candidates = [node for node in ast.walk(tree) if isinstance(node, ast.Attribute)
                  and isinstance(node.ctx, ast.Load) and isinstance(node.value, ast.Call)
                  and isinstance(node.value.func, ast.Name) and node.value.func.id == '__import__']
    if not candidates or any(event.name == '__import__' for event in binding_events(tree)):
        return {}
    parents = {child: node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)}
    capabilities = {'builtins', '__builtin__', 'sys', 'importlib', 'queue', 'threading',
                    'unittest', 'mock', 'pytest', '_pytest'} | set(forbidden_imports)
    reads = {}
    for member in candidates:
        call = member.value
        if (not isinstance(call, ast.Call) or not isinstance(call.func, ast.Name) or call.func.id != '__import__'
                or len(call.args) != 1 or not isinstance(call.args[0], ast.Constant)
                or not isinstance(call.args[0].value, str)):
            continue
        module = call.args[0].value.split('.')
        if not all(part.isidentifier() and not keyword.iskeyword(part) for part in module) or module[0] in capabilities:
            continue
        keywords = {item.arg: item.value for item in call.keywords}
        if (len(keywords) != len(call.keywords) or not {'fromlist'} <= keywords.keys()
                or keywords.keys() - {'fromlist', 'level'}):
            continue
        level = keywords.get('level', ast.Constant(value=0))
        members = keywords['fromlist']
        if (not isinstance(level, ast.Constant) or type(level.value) is not int or level.value != 0
                or not isinstance(members, (ast.List, ast.Tuple)) or len(members.elts) != 1
                or not isinstance(members.elts[0], ast.Constant) or not isinstance(members.elts[0].value, str)
                or not member.attr.isidentifier() or member.attr.startswith('__')
                or member.attr in _REFLECTIVE | _NAMESPACE_FUNCTIONS
                or members.elts[0].value != member.attr
                or isinstance(parents.get(member), (ast.Attribute, ast.Subscript))):
            continue
        reads[member] = (call.args[0].value, member.attr)
    return reads



def literal_registry_reads(tree: ast.AST, *, forbidden_imports: AbstractSet[str] = frozenset()
                           ) -> dict[ast.Assign, tuple[str, tuple[ast.Compare, ...]]]:
    """Prove a local, literal sys.modules lookup used only by direct member calls.

    This is an analysis projection, never a runtime import. A potential module is
    the conservative replacement for an optional registry read; only its exact
    null-result comparisons can be replaced by an unknown predicate. Every other
    registry operation, escaping alias, rebinding or reflective member stays open.
    """
    nodes = tuple(ast.walk(tree))
    registry = [node for node in nodes if isinstance(node, ast.Attribute) and node.attr == 'modules'
                and isinstance(node.value, ast.Name) and node.value.id == 'sys']
    if not registry:
        return {}
    parents = {child: node for node in nodes for child in ast.iter_child_nodes(node)}
    bindings: dict[str, list[ast.AST]] = {}
    for event in binding_events(tree):
        bindings.setdefault(event.name, []).append(event.node)
    loads: dict[str, list[ast.Name]] = {}
    for node in nodes:
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
            loads.setdefault(node.id, []).append(node)
    sys_bindings = bindings.get('sys', [])
    if (len(sys_bindings) != 1 or not isinstance(sys_bindings[0], ast.Import)
            or not any(alias.name == 'sys' and alias.asname in (None, 'sys') for alias in sys_bindings[0].names)
            or any(isinstance(node, ast.ImportFrom) and any(alias.name == '*' for alias in node.names) for node in nodes)):
        return {}
    registry_nodes = set(registry)
    sys_loads = loads.get('sys', ())
    if len(set(sys_loads)) != len(sys_loads) or any(parents.get(node) not in registry_nodes for node in sys_loads):
        return {}
    owner = binding_owner(sys_bindings[0], parents)
    if not isinstance(owner, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return {}
    declarations = {name for node in nodes if isinstance(node, (ast.Global, ast.Nonlocal)) for name in node.names}
    if 'sys' in declarations:
        return {}
    capabilities = {'builtins', '__builtin__', 'sys', 'importlib', 'queue', 'threading',
                    'unittest', 'mock', 'pytest', '_pytest'} | set(forbidden_imports)
    result = {}
    for member in registry:
        getter = parents.get(member)
        call = parents.get(getter)
        assignment = parents.get(call)
        if (not isinstance(member.ctx, ast.Load) or not isinstance(getter, ast.Attribute)
                or getter.value is not member or getter.attr != 'get' or not isinstance(getter.ctx, ast.Load)
                or not isinstance(call, ast.Call) or call.func is not getter or len(call.args) != 1 or call.keywords
                or not isinstance(call.args[0], ast.Constant) or not isinstance(call.args[0].value, str)
                or not isinstance(assignment, ast.Assign) or assignment.value is not call
                or len(assignment.targets) != 1 or not isinstance(assignment.targets[0], ast.Name)
                or binding_owner(assignment, parents) is not owner):
            return {}
        module = call.args[0].value
        parts = module.split('.')
        if (not all(part.isidentifier() and not keyword.iskeyword(part) for part in parts)
                or parts[0] in capabilities):
            return {}
        alias = assignment.targets[0]
        if alias.id in declarations or bindings.get(alias.id) != [alias]:
            return {}
        checks = []
        direct_calls = 0
        alias_loads = loads.get(alias.id, ())
        if len(set(alias_loads)) != len(alias_loads):
            return {}
        for use in alias_loads:
            if binding_owner(use, parents) is not owner:
                return {}
            parent = parents.get(use)
            if (isinstance(parent, ast.Compare) and parent.left is use and len(parent.ops) == 1
                    and isinstance(parent.ops[0], (ast.Is, ast.IsNot)) and len(parent.comparators) == 1
                    and isinstance(parent.comparators[0], ast.Constant) and parent.comparators[0].value is None):
                checks.append(parent)
                continue
            if (isinstance(parent, ast.Attribute) and parent.value is use and isinstance(parent.ctx, ast.Load)
                    and not parent.attr.startswith('__') and parent.attr not in _REFLECTIVE | _NAMESPACE_FUNCTIONS
                    and isinstance(parents.get(parent), ast.Call) and parents[parent].func is parent):
                direct_calls += 1
                continue
            return {}
        if not direct_calls or not checks:
            return {}
        result[assignment] = (module, tuple(checks))
    return result


def binding_events(tree: ast.AST) -> tuple[Binding, ...]:
    """Enumerate lexical bindings, including names stored in AST string fields.

    Events retain their syntax node so callers can check lexical scope and
    distinguish one permitted import/assignment from subsequent rebinding.
    """
    events = []
    type_parameters = tuple(getattr(ast, name) for name in ('TypeVar', 'ParamSpec', 'TypeVarTuple')
                            if hasattr(ast, name))
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
            events.append(Binding(node.id, node))
        elif isinstance(node, ast.arg):
            events.append(Binding(node.arg, node))
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            events.append(Binding(node.name, node))
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            for alias in node.names:
                name = alias.asname or (alias.name.split('.')[0] if isinstance(node, ast.Import) else alias.name)
                events.append(Binding(name, node))
        elif isinstance(node, (ast.ExceptHandler, ast.MatchAs, ast.MatchStar)) and node.name:
            events.append(Binding(node.name, node))
        elif isinstance(node, ast.MatchMapping) and node.rest:
            events.append(Binding(node.rest, node))
        elif type_parameters and isinstance(node, type_parameters):
            events.append(Binding(node.name, node))
    return tuple(events)


def namespace_is_closed(tree: ast.AST, *, allow_instrumentation: bool = False,
                        static_import_reads: bool = False, forbidden_imports: AbstractSet[str] = frozenset()) -> bool:
    """Refuse declared namespace/reflection capabilities, without alias inference.

    Ordinary mock imports are compatible with member demands, but IPC projection
    admits no instrumentation. This does not constrain hidden external effects.
    """
    bound = {event.name for event in binding_events(tree)}
    if '__builtins__' in bound:
        return False
    roots = {'builtins', '__builtin__'}
    if not allow_instrumentation:
        roots |= {'unittest', 'mock', 'pytest', '_pytest'}
    reflective = _REFLECTIVE
    functions = _NAMESPACE_FUNCTIONS
    permitted_importers = None

    for node in ast.walk(tree):
        if isinstance(node, ast.Import) and any(alias.name.split('.')[0] in roots for alias in node.names):
            return False
        if isinstance(node, ast.ImportFrom) and (
                (node.module or '').split('.')[0] in roots
                or any(alias.name == '*' or alias.name in reflective or alias.name in functions for alias in node.names)):
            return False
        if isinstance(node, ast.Attribute) and (node.attr in reflective or (
                node.attr in {'type', 'bytes', 'len', 'OSError', 'getattr'} and isinstance(node.ctx, (ast.Store, ast.Del)))):
            return False
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load) and node.id in functions:
            if node.id == '__import__' and static_import_reads:
                if permitted_importers is None:
                    permitted_importers = {member.value.func for member in literal_import_reads(tree, forbidden_imports=forbidden_imports)}
                if node in permitted_importers:
                    continue
            return False
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and (
                node.value in reflective or node.value.startswith(('builtins.', '__builtin__.', '__builtins__.'))):
            return False
    return True


def queue_declaration_candidates(tree: ast.Module) -> Callable[[str], tuple[ast.Module, int]] | None:
    """Index a closed, scalar-projected module of independent declarations.

    Use every syntactic name in a declaration, including names in nested scopes.
    The resulting superset goes through the normal exact export slicer. Repeated
    bindings retain source order. Wildcards, mutation and control flow at module
    scope require the full projection.
    """
    bindings, dependencies, sizes = {}, [], []
    for index, node in enumerate(tree.body):
        children = tuple(ast.walk(node))
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            bound = (node.name,)
        elif isinstance(node, (ast.Import, ast.ImportFrom)) and all(a.name != '*' for a in node.names):
            bound = tuple(a.asname or a.name.split('.')[0] for a in node.names)
        elif isinstance(node, (ast.Assign, ast.AnnAssign)):
            targets = set(node.targets) if isinstance(node, ast.Assign) else {node.target}
            if not all(isinstance(target, ast.Name) for target in targets) or any(
                    isinstance(child, (ast.Name, ast.Subscript, ast.Attribute))
                    and isinstance(child.ctx, (ast.Store, ast.Del)) and child not in targets
                    for child in children):
                return None
            bound = tuple(target.id for target in targets)
        else:
            return None
        for name in bound:
            bindings.setdefault(name, []).append(index)
        dependencies.append({child.id for child in children if isinstance(child, ast.Name)})
        sizes.append(len(children))

    # The exact slicer can introduce this predicate when dropping a condition.
    if '__getzilla_unknown_predicate__' in bindings:
        return None

    def candidates(name: str) -> tuple[ast.Module, int]:
        pending, visited, selected = [name], {name}, set()
        while pending:
            for index in bindings.get(pending.pop(), ()):
                if index not in selected:
                    selected.add(index)
                    unseen = dependencies[index] - visited
                    visited.update(unseen)
                    pending.extend(unseen)
        return (ast.Module(body=[tree.body[i] for i in sorted(selected)], type_ignores=[]),
                1 + sum(sizes[i] for i in selected))

    return candidates


def _queue_export_slice_prepared(tree: ast.Module, requested: frozenset[str], *, work_limit: int) -> ast.Module:
    """Read an owned scalar tree; copy selected declarations before rewriting."""
    import copy

    @lru_cache(maxsize=None)
    def names(node: ast.AST) -> set[str]:
        return {item.id for item in ast.walk(node) if isinstance(item, ast.Name)}

    @lru_cache(maxsize=None)
    def writes(node: ast.AST) -> set[str]:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            return {node.name}
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            return {alias.asname or alias.name.split('.')[0] for alias in node.names}
        targets = [item for item in ast.walk(node)
                   if isinstance(item, (ast.Name, ast.Attribute, ast.Subscript))
                   and isinstance(item.ctx, (ast.Store, ast.Del))]
        return set().union(*(names(item) for item in targets)) if targets else set()

    memo: dict[tuple[int, frozenset[str], bool, int], list[ast.stmt]] = {}

    def closure(body: list[ast.stmt], seeds: set[str], *, returns: bool = False, depth: int = 0) -> list[ast.stmt]:
        if depth > 64:
            raise ArchitectureError('queue export syntax depth limit exceeded', code='limit')
        key = (id(body), frozenset(seeds), returns, depth)
        if key in memo:
            return memo[key]
        selected: dict[int, ast.stmt] = {}
        wanted = set(seeds)
        for _ in range(work_limit):
            previous = (len(wanted), len(selected))
            for index, node in enumerate(body):
                wildcard = isinstance(node, ast.ImportFrom) and any(alias.name == '*' for alias in node.names)
                mutation = isinstance(node, ast.Expr) and isinstance(node.value, ast.Call) and bool(names(node) & wanted)
                returning = returns and not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and any(isinstance(item, (ast.Return, ast.Yield, ast.YieldFrom)) for item in ast.walk(node))
                if not (writes(node) & wanted or wildcard or mutation or returning):
                    continue
                chosen = node
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    chosen = copy.copy(node)
                    chosen.body = closure(node.body, set(), returns=True, depth=depth + 1) or [ast.Pass()]
                    chosen.returns = None
                    chosen.args = copy.deepcopy(node.args)
                    for argument in (*chosen.args.posonlyargs, *chosen.args.args, *chosen.args.kwonlyargs,
                                     *([chosen.args.vararg] if chosen.args.vararg else []),
                                     *([chosen.args.kwarg] if chosen.args.kwarg else [])):
                        argument.annotation = None
                elif isinstance(node, (ast.If, ast.While, ast.For, ast.AsyncFor, ast.Try, ast.With, ast.AsyncWith)):
                    chosen = copy.copy(node)
                    for field in ('body', 'orelse', 'finalbody'):
                        if hasattr(node, field):
                            setattr(chosen, field, closure(getattr(node, field), wanted, returns=returns, depth=depth + 1))
                    if hasattr(chosen, 'test') and not (names(chosen.test) & wanted):
                        # The value interpreter joins both branches. Keep an
                        # unknown predicate so the projection cannot imply reachability.
                        chosen.test = ast.Name(id='__getzilla_unknown_predicate__', ctx=ast.Load())
                    if isinstance(chosen, (ast.For, ast.AsyncFor)) and not (names(chosen.target) & wanted):
                        chosen.iter = ast.Tuple(elts=[ast.Constant(value=None)], ctx=ast.Load())
                    if isinstance(chosen, ast.Try):
                        chosen.handlers = []
                        for handler in node.handlers:
                            selected_handler = copy.copy(handler)
                            selected_handler.type = None
                            selected_handler.body = closure(handler.body, wanted, returns=returns, depth=depth + 1)
                            chosen.handlers.append(selected_handler)
                selected[index] = chosen
                wanted.update(names(chosen))
            if previous == (len(wanted), len(selected)):
                result = [selected[index] for index in sorted(selected)]
                memo[key] = result
                return result
        raise ArchitectureError('queue export dependency limit exceeded', code='limit')

    return ast.Module(body=closure(tree.body, set(requested)), type_ignores=[])
