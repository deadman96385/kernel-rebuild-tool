"""Resolve private functions bounded by uniquely owned public entries."""
from collections import Counter
from pathlib import Path
import re
from elftools.elf.elffile import ELFFile

from . import module_locals as ml, module_tables as mt
from .config import ConfigError


def globals_in(path, index, owners):
    """Use genuine, distinct STB_GLOBAL anchors with one independent Kbuild source."""
    result = []
    with Path(path).open('rb') as f:
        elf = ELFFile(f)
        sections = list(elf.iter_sections())
        for sym in elf.get_section_by_name('.symtab').iter_symbols():
            i = sym['st_shndx']
            if (not isinstance(i, int) or i == 0 or sym['st_info']['type'] != 'STT_FUNC'
                    or sym['st_info']['bind'] != 'STB_GLOBAL'):
                continue
            name, section = sym.name, sections[i].name
            paths = owners.get((section, name), [])
            if (len(paths) != 1 or index.locals.names[name] != 1
                    or not re.fullmatch(r'[A-Za-z_]\w*', name, re.ASCII)):
                continue
            pos, size = sym['st_value'], sym['st_size']
            if (size < 4 or pos % 4 or size % 4 or section not in index.exec
                    or pos+size > sections[i]['sh_size']
                    or index.module.functions.get((section, name)) != [(pos, size)]
                    or index.entries.get((section, 0, pos)) != (name, size)):
                continue
            unit = Path(paths[0]).name
            x = ml.Local(name, section, pos, size, True, unit)
            if index.locals.isolated(x) and mt.callback(index, section, pos) == name:
                result.append(x)
    return result


def runs(path, index, owners):
    """Whole sequences of text symbols without aliases, gaps or interior boundaries."""
    anchors = globals_in(path, index, owners)
    grouped = {}
    for x in index.locals.rows:
        if x.function:
            grouped.setdefault(x.section, []).append(x)
    for x in anchors:
        grouped.setdefault(x.section, []).append(x)
    anchors = set(anchors)
    for sec, rows in grouped.items():
        rows.sort(key=lambda x: x.start)
        prior = None
        for j, right in enumerate(rows):
            if right not in anchors:
                continue
            i, prior = prior, j
            if i is None or j-i < 2:
                continue
            items = rows[i:j+1]
            if (any(x.size < 4 or x.size % 4 or x.start % 4 or not index.locals.isolated(x)
                    for x in items) or any(x.start+x.size != y.start for x, y in zip(items, items[1:]))):
                continue
            yield (sec, items[0].name, items[-1].name), items


def additions(stock, trial, stock_path, trial_path, owners, prior):
    """Only entire groups with pre-existing sibling, occurrence and ownership checks."""
    before = dict(runs(stock_path, stock, owners))
    names = Counter((x.unit, x.name) for x in trial.locals.rows)
    for key, ys in runs(trial_path, trial, owners):
        xs = before.get(key)
        if (not xs or [x.token for x in xs] != [y.token for y in ys]
                or xs[0].size != ys[0].size or xs[-1].size != ys[-1].size):
            continue
        # Keep private occurrences with the left endpoint's sole translation unit.
        unit = ys[0].unit
        source, = owners[key[0], key[1]]
        if any(y.unit != unit or names[y.unit, y.name] != 1 or
               [p for p in owners.get((y.section, y.name), ()) if Path(p).name == unit] != [source]
               for y in ys[1:-1]):
            continue
        group = list(ml.bounded(stock, trial, xs, ys))
        if len(group) != len(ys)-2:
            continue
        for x, y, proof in group:
            label = f'{y.name}@{unit}'
            if label in stock.locals.names or label in trial.locals.names:
                raise ConfigError(f'public anchor label already exists {label}')
            if label in prior:
                row = prior[label]
                if (row['stock'], row['trial'], row['section']) != (x.start, y.start, x.section):
                    raise ConfigError(f'conflicting private symbol binding {label}')
                continue
            yield label, x, y, dict(proof, method='public boundaries', source_path=source,
                                    stock_bounds=[xs[0].start, xs[-1].start],
                                    trial_bounds=[ys[0].start, ys[-1].start])


def refresh(index, path, private):
    """Replay the existing sibling-table tests now that callback entries have names."""
    with Path(path).open('rb') as f:
        elf = ELFFile(f)
        found, _ = mt.table_identities(index, list(elf.iter_sections()),
                                       list(elf.get_section_by_name('.symtab').iter_symbols()))
    extra = {}
    for site, row in found.items():
        symbol = row[2].get('callback')
        if site not in index.children and symbol in private and private[symbol]['kind'] == 'function':
            extra[site] = row
    return extra


def apply(stock, trial, stock_path, trial_path, owners, prior):
    if not any(x.function and trial.locals.names[x.name] > 1 for x in trial.locals.rows):
        return prior
    left, right, extra = {}, {}, {}
    for label, x, y, proof in additions(stock, trial, stock_path, trial_path, owners, prior):
        if (label in extra or (x.section, 0, x.start) in stock.entries
                or (y.section, 0, y.start) in trial.entries):
            raise ConfigError(f'public anchor site already claimed {label}')
        left[label], right[label] = x, y
        extra[label] = dict(symbol=y.name, stock_symbol=x.name, source=y.unit, section=y.section,
                            kind='function', stock=x.start, trial=y.start,
                            stock_size=x.size, trial_size=y.size, **proof)
    if extra:
        ml.extend(stock, left)
        ml.extend(trial, right)
    records = {**prior, **extra}
    if not records:
        return records
    a = refresh(stock, stock_path, records)
    b = refresh(trial, trial_path, records)
    for site in a.keys() & b.keys():
        if a[site] == b[site]:
            stock.children[site] = a[site]
            trial.children[site] = b[site]
    return records
