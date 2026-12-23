"""Starts a Python program and pushes it past whatever would stop it: errors, exits, waiting, missing arguments, loops that never end.

A script that crashes on line 3 because nobody gave it an address looks harmless. What it does on line 30 still matters.

    push.py script.py        push.py -m package"""
import ast, builtins, importlib.machinery, os, sys, time

ROOT, spins, real_sleep = "/work/", {}, time.sleep


def tired(loop):
    """True when a loop has had enough turns."""
    n, since = spins.get(loop, (0, time.monotonic())); spins[loop] = n + 1, since
    return n > 3000 or n > 20 and time.monotonic() - since > 1


class Push(ast.NodeTransformer):
    """Every statement gets its own safety net, so the next one always gets its turn."""
    alone = ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Return, ast.Break, ast.Continue, ast.Global, ast.Nonlocal, ast.Pass

    def net(self, body):
        out = []
        for i, s in enumerate(body):
            s = self.visit(s); doc = not i and isinstance(s, ast.Expr) and isinstance(s.value, ast.Constant); future = isinstance(s, ast.ImportFrom) and s.module == "__future__"
            out.append(s if doc or future or isinstance(s, self.alone) else ast.copy_location(ast.Try(body=[s], handlers=[ast.ExceptHandler(type=None, name=None, body=[ast.Pass()])], orelse=[], finalbody=[]), s))
        return out

    def generic_visit(self, node):
        for field in ("body", "orelse", "finalbody"):
            if isinstance(stmts := getattr(node, field, None), list) and stmts and isinstance(stmts[0], ast.stmt): setattr(node, field, self.net(stmts))
        for field in ("handlers", "cases"):
            for x in getattr(node, field, []): self.generic_visit(x)
        if isinstance(node, (ast.While, ast.For)):
            node.body.insert(0, ast.copy_location(ast.If(test=ast.Call(func=ast.Name("__tired__", ast.Load()), args=[ast.Constant(f"{node.lineno}.{node.col_offset}")], keywords=[]), body=[ast.Break()], orelse=[]), node))
        return node


def pushed(source, path):
    tree = Push().visit(ast.parse(source, path)); return compile(ast.fix_missing_locations(tree), path, "exec", dont_inherit=True)


def main(args):
    sys.setrecursionlimit(5000); sys.dont_write_bytecode = True; builtins.__tired__ = tired
    time.sleep = lambda s=0: real_sleep(min(max(s, 0), .02)); os._exit = sys.exit; plain = importlib.machinery.SourceFileLoader.source_to_code
    def source_to_code(self, data, path, **k):
        try: return pushed(data, str(path)) if str(path).startswith(ROOT) else plain(self, data, path, **k)
        except (SyntaxError, ValueError, RecursionError): return plain(self, data, path, **k)
    importlib.machinery.SourceFileLoader.source_to_code = source_to_code
    package = args[1] if args[0] == "-m" else None; path = os.path.abspath(f"{package}/__main__.py" if package else args[0]); sys.path[0] = os.getcwd() if package else os.path.dirname(path)
    main = type(sys)("__main__"); main.__dict__.update(__file__=path, __package__=package, __builtins__=builtins); sys.modules["__main__"] = main
    if package: __import__(package)
    with open(path, "rb") as f: source = f.read()
    sys.argv = [path, "http://target.example/", "80"]; exec(pushed(source, path), main.__dict__)


if __name__ == "__main__": main(sys.argv[1:])
