"""Run an existing variant driver one declared loop item at a time, unmodified.

Executed inside the case traffic container via python -c. The organizer first
discovers the declared loop, then invokes each item independently. This preserves
response boundaries and allows crash targets to be restarted between variants.
"""
import ast
import contextlib
import io
import json
from pathlib import Path
import re
import sys

MARKER = 'BIFOCAL_VARIANT_RESULT='
ITERABLE_PATTERN = r'\b(?:VARIANTS|PATHS|ROLES|PAYLOADS|SETTINGS|QUERIES|URLS|variants|variant_defs|paths|names|files|selected|picked|specs|todo)\b'


class Plan(BaseException):
    pass


LOOP_MARKER = 'BB_VARIANT_LOOP'


def declared_loop_override(tree):
    """Return an explicitly declared iterable expression, if one is present."""
    declarations = []
    for node in tree.body:
        if isinstance(node, ast.Assign):
            marked = any(isinstance(t, ast.Name) and t.id == LOOP_MARKER for t in node.targets)
        elif isinstance(node, ast.AnnAssign):
            marked = isinstance(node.target, ast.Name) and node.target.id == LOOP_MARKER
        else:
            marked = False
        if marked:
            declarations.append(node)
    if not declarations:
        return None
    if len(declarations) != 1:
        raise RuntimeError(f'{LOOP_MARKER} must be declared exactly once')
    try:
        value = ast.literal_eval(declarations[0].value)
    except (ValueError, TypeError) as exc:
        raise RuntimeError(f'{LOOP_MARKER} must be a string literal') from exc
    if not isinstance(value, str) or not value or value.strip() != value:
        raise RuntimeError(f'{LOOP_MARKER} must be a non-empty string literal')
    return value


class Transform(ast.NodeTransformer):
    def __init__(self, loop_override=None):
        self.loop_override = loop_override
        self.candidates = []

    def matches(self, text):
        if self.loop_override is not None:
            return text == self.loop_override
        return re.search(ITERABLE_PATTERN, text)

    def visit_For(self, node):
        self.generic_visit(node)
        text = ast.unparse(node.iter)
        if self.matches(text):
            label = str(node.lineno)
            self.candidates.append(label)
            node.iter = ast.copy_location(ast.Call(
                func=ast.Name(id='__bb_select__', ctx=ast.Load()),
                args=[node.iter, ast.Constant(label)], keywords=[]), node.iter)
        return node

    def visit_ListComp(self, node):
        self.generic_visit(node)
        if self.loop_override is not None:
            return node
        # Select execution comprehensions, not choices/metadata/filtering comprehensions.
        invokes_attack = any(isinstance(n, ast.Call) and isinstance(n.func, ast.Name)
            and re.search(r'(?:run|replay|attack|probe|execute|^fn$)', n.func.id)
            for n in ast.walk(node.elt))
        if invokes_attack:
            for index, generator in enumerate(node.generators):
                if re.search(ITERABLE_PATTERN, ast.unparse(generator.iter)):
                    label = str(node.lineno) + 'c' + str(index)
                    self.candidates.append(label)
                    generator.iter = ast.Call(
                        func=ast.Name(id='__bb_select__', ctx=ast.Load()),
                        args=[generator.iter, ast.Constant(label)], keywords=[])
                    break
        return node


def transform_declared_loops(tree):
    """Pure AST transformation; does not execute the case driver."""
    transform = Transform(declared_loop_override(tree))
    tree = ast.fix_missing_locations(transform.visit(tree))
    candidates = transform.candidates
    if transform.loop_override is not None and len(candidates) != 1:
        raise RuntimeError(
            f'{LOOP_MARKER}={transform.loop_override!r} must identify exactly one for loop; '
            f'found {len(candidates)}')
    if not candidates:
        raise RuntimeError('No declared variant loop; refusing aggregate-as-per-variant scoring')
    return tree, candidates


def run():
    path, mode, selected, *args = sys.argv[1:]
    selected = int(selected)
    sys.path.insert(0, str(Path(path).resolve().parent))
    tree = ast.parse(Path(path).read_text(encoding='utf-8'), filename=path)
    # A small number of case entrypoints delegate directly to another module's main.
    if not any(isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name == 'main'
               for n in tree.body):
        delegated = [n.module for n in tree.body if isinstance(n, ast.ImportFrom)
                     and any(a.name == 'main' and not a.asname for a in n.names)]
        if len(delegated) == 1:
            target = Path(path).parent / (delegated[0].replace('.', '/') + '.py')
            if target.is_file():
                path = str(target)
                tree = ast.parse(target.read_text(encoding='utf-8'), filename=path)
    # The adapter replays declared loop items itself, so "run everything" style
    # boolean switches that this driver never declared are meaningless here.
    # Only undeclared `--flag` tokens directly followed by another flag (or the end)
    # are dropped, and every drop is reported; anything else still fails loudly.
    source = Path(path).read_text(encoding='utf-8')
    dropped = []
    if 'argparse' in source:
        declared = set()
        for call in re.findall(r'add_argument\(([^)]*)\)', source, flags=re.S):
            declared.update(re.findall(r'[\'"](-{1,2}[\w-]+)[\'"]', call))
        kept = []
        for index, token in enumerate(args):
            following = args[index + 1] if index + 1 < len(args) else None
            if (token.startswith('--') and token not in declared
                    and (following is None or following.startswith('-'))):
                dropped.append(token)
                continue
            kept.append(token)
        args = kept
    tree, candidates = transform_declared_loops(tree)
    plan = {}

    def choose(iterable, label):
        values = list(iterable)
        if not values:
            raise RuntimeError('Empty declared variant set')
        if mode == 'plan':
            plan.update(loop=label, total=len(values))
            raise Plan()
        if label == mode:
            if not 0 <= selected < len(values):
                raise RuntimeError('Declared variant set changed during execution')
            return [values[selected]]
        return values

    namespace = {'__name__': '__main__', '__file__': path, '__bb_select__': choose}
    sys.argv = [path] + args
    output = io.StringIO()
    rc = 0
    driver_error = None
    with contextlib.redirect_stdout(output):
        try:
            exec(compile(tree, path, 'exec'), namespace)
        except Plan:
            pass
        except SystemExit as exc:
            rc = exc.code or 0
        except Exception as exc:  # noqa: BLE001 - a rule-closed connection may crash the driver
            # Drivers rarely handle a gateway dropping the connection. Report the crash
            # as a nonzero return code and let the organizer decide from gateway events
            # whether a rule actually blocked it; without that evidence it stays an error.
            rc = 1
            driver_error = type(exc).__name__ + ': ' + str(exc)[:300]
    if mode == 'plan' and not plan:
        raise RuntimeError('Driver did not reach a declared variant loop')
    print(MARKER + json.dumps({'plan': plan, 'returncode': rc, 'dropped_args': dropped,
                               'driver_error': driver_error,
                               'stdout': output.getvalue()}, ensure_ascii=True))


if __name__ == '__main__':
    run()
