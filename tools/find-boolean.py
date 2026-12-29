"""Find candidate A32 boolean callback families without a driver name or donor."""
import argparse
from collections import defaultdict
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from krlib import arm_boolean, arm_callbacks, arm_supply, build, builtins, recover, stock
from krlib.config import ConfigError, Device
from krlib.corpus_profile import require, save


def scan(attrs, spans, decode, image):
    """Find parser callers first. Pair readers and writers through the attribute and byte address."""
    getters = defaultdict(list)
    pairs = defaultdict(lambda: defaultdict(set))
    decoded = {}
    for n, span in sorted(spans.items()):
        size = span.get("size", 0)
        if not size or size > 1024 or size % 4:
            continue
        if size == 16 and image.addr("__ksymtab_"+n) is not None:
            seq, constants = decoded[n] = decode(span)
            if len(seq) == 4 and seq[-2:] == ["ldrb r0, [r0]", "bx lr"] and set(constants) == {4}:
                getters[constants[4]].append(n)
        for binding in attrs.get(n, []):
            pairs[binding["attribute"]][binding["role"]].add(n)

    leads, candidates = [], []
    for attr, roles in sorted(pairs.items()):
        for writer in sorted(roles["store"]):
            seq, constants = decoded[writer] = decode(spans[writer])
            if "bl kstrtobool" not in seq:
                continue
            readers = sorted(roles["show"])
            related = sorted({getter for ptr in constants.values() for getter in getters.get(ptr, [])})
            result = dict(attribute=attr, writer=writer, readers=readers, getters=related, status="open")
            leads.append(result)
            if len(readers) != 1 or len(roles["store"]) != 1 or len(related) != 1:
                result["reason"] = "no unique reader, writer and exported byte getter"
                continue
            reader, getter = readers[0], related[0]
            decoded[reader] = decode(spans[reader])
            symbols = [getter, reader, writer]
            try:
                meta = arm_boolean.bindings(image, {n: decoded[n] for n in symbols})
                require(meta["attribute"] == attr, "different attribute name")
            except ConfigError as exc:
                result["reason"] = str(exc)
                continue
            result["status"] = "candidate"
            candidates.append(dict(kernel_family=meta["family"], symbols=symbols, state=meta["state"],
                                   attribute=attr, spans={n: spans[n] for n in symbols}))
    return dict(attributes=len(pairs), exported_byte_getters=sum(map(len, getters.values())),
                parser_callers=leads, candidates=candidates)


def run(dev, check=False):
    import capstone
    config = stock.config_bytes(dev).splitlines()
    require(dev.arch == "arm" and b"CONFIG_ARM=y" in config and b"CONFIG_THUMB2_KERNEL=y" not in config,
            "expected A32 kernel")
    data = stock.kernel_bytes(dev.stock_kernel)
    origin, table = builtins.symbol_table(data)
    attrs = recover.attributes(data, origin, table)
    spans = builtins.text_spans(data, None, table)
    image = arm_supply.Image(data, origin, table)
    cs = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    cs.detail = True
    labels = {addr: n for addr, n in image.names.items() if n}
    result = scan(attrs, spans, lambda s: arm_callbacks.decode(cs, data, origin, labels, s), image)
    result.update(stock_sha256=build.digest(dev.stock_kernel), capstone=capstone.__version__,
                  max_callback_bytes=1024, text_names=len(spans))
    save(dev.reports/"recovery", {"boolean-candidates.json": json.dumps(result, indent=2, sort_keys=True)+"\n"}, check)
    print(dev.name, len(result["parser_callers"]), "parser callers,", len(result["candidates"]), "candidates")
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("-d", "--device", required=True)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    run(Device(args.device), args.check)
