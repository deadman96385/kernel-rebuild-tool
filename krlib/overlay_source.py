"""Recover named DTS references from a symbol-bearing, external-target DT overlay."""
from collections import defaultdict
from pathlib import Path
import argparse
import re
import subprocess
import textwrap


def properties(lines):
    stack = []
    for line in lines:
        text = line.strip()
        if text.endswith(" {"):
            stack.append(text[:-2])
            continue
        if text == "};":
            stack.pop()
            continue
        key, eq, val = text.rstrip(";").partition(" = ")
        if eq:
            yield "/" + "/".join(stack[1:]), key, val


def cells(text):
    if not text.startswith("<") or not text.endswith(">"):
        raise ValueError("expected a cell array: " + text[:64])
    return text[1:-1].split()


def decode(lines):
    labels, handles, refs = {}, {}, defaultdict(dict)
    for node, key, val in properties(lines):
        if node == "/__symbols__":
            labels[val.strip('"')] = key
        elif node == "/__fixups__":
            for item in val.strip('"').split(r"\0"):
                path, name, off = item.rsplit(":", 2)
                refs[path, name][int(off)] = key
        elif node.startswith("/__local_fixups__/"):
            for off in cells(val):
                refs[node[len("/__local_fixups__"):], key][int(off, 0)] = None
        elif key == "phandle":
            handles[int(cells(val)[0], 0)] = node
    if not labels or not refs or set(handles.values()) != set(labels):
        raise ValueError("requires complete exported symbols and overlay fixups")
    return labels, handles, refs


def recover(text):
    """Return ordinary &target sections, letting dtc rebuild every fixup and phandle."""
    lines = text.splitlines()
    labels, handles, refs = decode(lines)
    result, stack = ["/dts-v1/;", "/plugin/;", ""], []
    for line in lines:
        token = line.strip()
        if not token or token == "/dts-v1/;":
            continue
        if token in ("__symbols__ {", "__fixups__ {", "__local_fixups__ {"):
            break
        if token.endswith(" {"):
            name = token[:-2]
            stack.append(name)
            node = "/" + "/".join(stack[1:])
            if len(stack) == 2:
                if not re.fullmatch(r"fragment@\d+", name):
                    raise ValueError("unexpected top-level node " + name)
                if result[-1] != "":
                    result.extend(["};", ""])
                target = refs.pop((node, "target"))
                if set(target) != {0} or not target[0]:
                    raise ValueError("expected an external fragment target")
                result.append("&" + target[0] + " {")
            elif len(stack) == 3:
                if name != "__overlay__":
                    raise ValueError("unexpected fragment child")
            else:
                if len(stack) > 3 and not result[-1].endswith("{"):
                    result.append("")
                prefix = labels[node] + ": " if node in labels else ""
                result.append("\t" * max(len(stack)-3, 0) + prefix + token)
        elif token == "};":
            depth = len(stack)
            stack.pop()
            if depth == 2:
                result.extend(["};", ""])
            elif depth > 3:
                result.append("\t" * (depth-3) + token)
        else:
            key, _, val = token.rstrip(";").partition(" = ")
            node = "/" + "/".join(stack[1:])
            if key in ("linux,phandle", "phandle") or (key == "target" and len(stack) == 2):
                continue
            offsets = refs.pop((node, key), {})
            if offsets:
                values = cells(val)
                for off, label in offsets.items():
                    if off < 0 or off % 4 or off >= 4*len(values):
                        raise ValueError("invalid fixup offset")
                    value = int(values[off // 4], 0)
                    if label is not None and value != 0xffffffff:
                        raise ValueError("unexpected external phandle")
                    values[off // 4] = "&" + (label or labels[handles[value]])
                token = key + " = <" + " ".join(values) + ">;"
            elif val.startswith('"'):
                # Avoid ambiguous octal escapes between strings or before digits.
                token = token.replace(r"\0", '", "')
            indent = "\t" * max(len(stack)-2, 1)
            if " = <" in token or " = [" in token:
                result.extend(textwrap.wrap(token, width=100, initial_indent=indent,
                    subsequent_indent=indent + "\t", break_long_words=False,
                    break_on_hyphens=False))
            else:
                result.append(indent + token)
    if refs:
        raise ValueError("unused fixups")
    return "\n".join(result)


def convert(path):
    raw = Path(path).read_bytes()
    text = subprocess.check_output(["dtc", "-qqq", "-I", "dtb", "-O", "dts"], input=raw).decode()
    source = recover(text)
    out = subprocess.check_output(["dtc", "-qqq", "-@", "-H", "both", "-I", "dts", "-O", "dtb"],
                                  input=source.encode())
    if out != raw:
        raise ValueError("source did not reproduce the original overlay")
    return source


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("overlay", type=Path)
    args = parser.parse_args()
    print(convert(args.overlay))
