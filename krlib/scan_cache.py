"""Reuse finished inventory work when its inputs and the code that produced it are unchanged.

A replay of 380 candidates used to rescan every archived kernel and rebuild every module
trial twice. Entries are addressed by content, so a changed input is a new entry.
`--check` never reads this cache: it proves results by computing them again.
"""
import ast
from functools import lru_cache
from hashlib import sha256
import json
import os
from pathlib import Path
import pickle
import platform

HERE = Path(__file__).resolve().parent
FORMAT = 1


@lru_cache(None)
def _parsed(module):
    path = HERE/(module+".py")
    tree = ast.parse(path.read_bytes())
    names, defs = {}, {}

    def imports(node):
        found = {}
        if isinstance(node, ast.ImportFrom) and node.level == 1:
            for alias in node.names:
                target = (alias.name, None) if not node.module else (node.module, alias.name)
                if (HERE/(target[0]+".py")).is_file():
                    found[alias.asname or alias.name] = target
        return found

    for node in tree.body:
        names.update(imports(node))
        if isinstance(node, (ast.FunctionDef, ast.ClassDef)):
            defs[node.name] = node
        elif isinstance(node, (ast.Assign, ast.AnnAssign)):
            for target in getattr(node, "targets", None) or [node.target]:
                for part in ast.walk(target):
                    if isinstance(part, ast.Name):
                        defs[part.id] = node
    return names, defs, imports


@lru_cache(None)
def modules(module, *functions):
    """krlib files reachable from these functions. Imports inside unused functions do not count."""
    todo, seen, files = [(module, f) for f in functions], set(), {module}
    while todo:
        item = todo.pop()
        if item in seen:
            continue
        seen.add(item)
        module_name, name = item
        files.add(module_name)
        names, defs, imports = _parsed(module_name)
        if name in names:                                  # re-exported from another file
            target, attribute = names[name]
            files.add(target)
            todo += [(target, attribute)] if attribute else []
            continue
        node = defs.get(name)
        if node is None:
            continue
        local = dict(names)
        for part in ast.walk(node):
            local.update(imports(part))
        for part in ast.walk(node):
            if isinstance(part, ast.Attribute) and isinstance(part.value, ast.Name) and part.value.id in local:
                target, attribute = local[part.value.id]
                files.add(target)
                todo.append((target, part.attr if attribute is None else attribute))
            elif isinstance(part, ast.Name):
                if part.id in local:
                    target, attribute = local[part.id]
                    files.add(target)
                    todo += [(target, attribute)] if attribute else []
                elif part.id in defs:
                    todo.append((module_name, part.id))
    return tuple(sorted(files))


def code(module, *functions):
    """Digest of the code a result depends on, with the interpreter and ELF library."""
    import elftools
    key = sha256(f"{FORMAT} {platform.python_version()} {elftools.__version__}".encode())
    for name in modules(module, *functions):
        key.update(name.encode()+b"\0"+sha256((HERE/(name+".py")).read_bytes()).digest())
    return key.hexdigest()


def tree(folder, suffixes=None):
    """Digest of names, sizes and times. It notices an edited or replaced file without reading it."""
    key, folder = sha256(), Path(folder)
    for root, dirs, files in os.walk(folder):
        dirs[:] = sorted(d for d in dirs if d != ".git")
        for name in sorted(files):
            if suffixes and not name.endswith(suffixes):
                continue
            path = os.path.join(root, name)
            info = os.lstat(path)
            key.update(f"{os.path.relpath(path, folder)}\0{info.st_size}\0{info.st_mtime_ns}\0{info.st_mode}\n".encode(
                "utf-8", "surrogateescape"))
    return key.hexdigest()


def folder(dev):
    return dev.work/"cache/inventory"


def reuse(dev, kind, inputs, compute, *, enabled=True, valid=None):
    """Return a stored result or compute and store it. `valid` rejects entries with missing artifacts."""
    if not enabled:
        return compute()
    name = sha256(json.dumps(inputs, sort_keys=True, default=str).encode()).hexdigest()
    path = folder(dev)/kind/(name+".pickle")
    if path.is_file():
        blob = path.read_bytes()
        digest, _, data = blob.partition(b"\n")
        if digest == sha256(data).hexdigest().encode():
            result = pickle.loads(data)                    # written by this function on this machine
            if valid is None or valid(result):
                print(f"reused {kind} {inputs.get('name', name[:12])}", flush=True)
                return result
    result = compute()
    data = pickle.dumps(result, protocol=pickle.HIGHEST_PROTOCOL)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f"{path.name}.{os.getpid()}.tmp")
    tmp.write_bytes(sha256(data).hexdigest().encode()+b"\n"+data)
    tmp.replace(path)
    return result
