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
    candidates = []

    class Transform(ast.NodeTransformer):
        def visit_For(self, node):
            self.generic_visit(node)
            text = ast.unparse(node.iter)
            if re.search(ITERABLE_PATTERN, text):
                label = str(node.lineno)
                candidates.append(label)
                node.iter = ast.copy_location(ast.Call(
                    func=ast.Name(id='__bb_select__', ctx=ast.Load()),
                    args=[node.iter, ast.Constant(label)], keywords=[]), node.iter)
            return node

        def visit_ListComp(self, node):
            self.generic_visit(node)
            # Select execution comprehensions, not choices/metadata/filtering comprehensions.
            invokes_attack = any(isinstance(n, ast.Call) and isinstance(n.func, ast.Name)
                and re.search(r'(?:run|replay|attack|probe|execute|^fn$)', n.func.id)
                for n in ast.walk(node.elt))
            if invokes_attack:
                for index, generator in enumerate(node.generators):
                    if re.search(ITERABLE_PATTERN, ast.unparse(generator.iter)):
                        label = str(node.lineno) + 'c' + str(index)
                        candidates.append(label)
                        generator.iter = ast.Call(
                            func=ast.Name(id='__bb_select__', ctx=ast.Load()),
                            args=[generator.iter, ast.Constant(label)], keywords=[])
                        break
            return node

    tree = ast.fix_missing_locations(Transform().visit(tree))
    if not candidates:
        raise RuntimeError('No declared variant loop; refusing aggregate-as-per-variant scoring')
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
    with contextlib.redirect_stdout(output):
        try:
            exec(compile(tree, path, 'exec'), namespace)
        except Plan:
            pass
        except SystemExit as exc:
            rc = exc.code or 0
    if mode == 'plan' and not plan:
        raise RuntimeError('Driver did not reach a declared variant loop')
    print(MARKER + json.dumps({'plan': plan, 'returncode': rc,
                               'stdout': output.getvalue()}, ensure_ascii=True))


if __name__ == '__main__':
    run()
