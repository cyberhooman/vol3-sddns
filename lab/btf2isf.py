"""Makes a Volatility 3 symbol file from what every running kernel carries: its BTF type data and its System.map.

    python btf2isf.py <btf file> <System.map> <text of /proc/version> <symbol file to copy the types of variables from> <out.json.xz>
No debug package is needed. BTF does not say which type a global variable has, so that comes from another kernel's symbol file.
"""
import base64, json, lzma, struct, sys


def convert(btf: bytes, system_map: str, banner: bytes, other: dict) -> dict:
    magic, _, _, head, t_off, t_len, s_off, s_len = struct.unpack_from("<HBBIIIII", btf)
    assert magic == 0xEB9F, "not BTF"
    strings, data = btf[head + s_off: head + s_off + s_len], btf[head + t_off: head + t_off + t_len]
    text = lambda at: strings[at: strings.index(b"\0", at)].decode()
    types, at = [None], 0
    while at < len(data):
        name, info, size = struct.unpack_from("<III", data, at); at += 12
        kind, many, flag = info >> 24 & 31, info & 0xFFFF, info >> 31
        words = {1: 1, 3: 3, 4: 3 * many, 5: 3 * many, 6: 2 * many, 13: 2 * many, 14: 1, 15: 3 * many, 17: 1, 19: 3 * many}.get(kind, 0)
        types.append((kind, text(name), size, flag, struct.unpack_from(f"<{words}I", data, at))); at += 4 * words
    base = {"void": {"size": 0, "signed": False, "kind": "void", "endian": "little"}, "pointer": {"size": 8, "signed": False, "kind": "int", "endian": "little"}}
    user, enums, names, percpu = {}, {}, {}, {}

    def label(i):  # structs, unions and enums without a name get one, and a second struct with the same name too
        if i not in names:
            kind, name = types[i][0], types[i][1]
            space = "enum" if kind in (6, 19) else "user"
            names[i] = name if name and names.setdefault((space, name), i) == i else f"unnamed_{i:x}" if not name else f"{name}_{i:x}"
        return names[i]

    def ref(i):
        if i == 0: return {"kind": "base", "name": "void"}
        kind, name, size, _, more = types[i]
        if kind in (8, 9, 10, 11, 18): return ref(size)
        if kind == 1:
            how = more[0] >> 24
            base[name] = {"size": size, "signed": bool(how & 1), "kind": "bool" if how & 4 else "char" if name in ("char", "signed char", "unsigned char") else "int", "endian": "little"}
            return {"kind": "base", "name": name}
        if kind == 16: base[name] = {"size": size, "signed": True, "kind": "float", "endian": "little"}; return {"kind": "base", "name": name}
        if kind == 2: return {"kind": "pointer", "subtype": ref(size)}
        if kind == 3: return {"kind": "array", "count": more[2], "subtype": ref(more[0])}
        if kind in (4, 5): return {"kind": "struct" if kind == 4 else "union", "name": label(i)}
        if kind == 7: return {"kind": "union" if types[i][3] else "struct", "name": name}
        if kind in (6, 19): return {"kind": "enum", "name": label(i)}
        return {"kind": "function"}

    def size_of(i):
        kind, _, size, _, more = types[i]
        return size_of(size) if kind in (8, 9, 10, 11, 18) else 8 if kind == 2 else more[2] * size_of(more[0]) if kind == 3 else size

    for i, item in enumerate(types):
        if item is None: continue
        kind, name, size, flag, more = item
        if kind in (4, 5):
            fields = {}
            for n in range(len(more) // 3):
                f_name, f_type, where = more[3 * n: 3 * n + 3]
                bits, where = (where >> 24, where & 0xFFFFFF) if flag else (0, where)
                entry = {"type": ref(f_type), "offset": where // 8}
                if bits:
                    unit = size_of(f_type); start = where // 8 // unit * unit
                    entry = {"type": {"kind": "bitfield", "bit_length": bits, "bit_position": where - 8 * start, "type": entry["type"]}, "offset": start}
                if not f_name: entry["anonymous"] = True
                fields[text(f_name) or f"unnamed_field_{n:x}"] = entry
            user[label(i)] = {"size": size, "fields": fields, "kind": "struct" if kind == 4 else "union"}
        elif kind in (6, 19):
            step = 2 if kind == 6 else 3; signed = flag; values = {}
            for n in range(len(more) // step):
                v = more[step * n + 1] | (more[step * n + 2] << 32 if step == 3 else 0); top = 32 if step == 2 else 64
                values[text(more[step * n])] = v - (1 << top) if v >> top - 1 and (signed or v >> top - 1 and size < 8 and flag) else v
            enums[label(i)] = {"size": size, "base": {1: "unsigned char", 2: "short unsigned int", 8: "long unsigned int"}.get(size, "unsigned int"), "constants": values}
        elif kind == 14: percpu[name] = ref(size)
        elif kind == 1: ref(i)
    for i, item in enumerate(types):  # structs that are only named, never described
        if item and item[0] == 7 and item[1] not in user: user[item[1]] = {"size": 0, "fields": {}, "kind": "struct"}
    for n, b in (("unsigned int", 4), ("unsigned char", 1), ("short unsigned int", 2), ("long unsigned int", 8)): base.setdefault(n, {"size": b, "signed": False, "kind": "char" if b == 1 else "int", "endian": "little"})

    def known(t):  # can a type from the other kernel be used with this one?
        if not isinstance(t, dict): return True
        if t["kind"] in ("struct", "union", "class") and t["name"] not in user or t["kind"] == "enum" and t["name"] not in enums or t["kind"] == "base" and t["name"] not in base: return False
        return "name" in t and t["name"].startswith("unnamed_") is False or "name" not in t and known(t.get("subtype"))
    symbols = {}
    for line in system_map.splitlines():
        address, _, name = line.split()[:3]
        entry = {"address": int(address, 16)}
        kind = percpu.get(name) or other["symbols"].get(name, {}).get("type")
        if kind and (name in percpu or known(kind)): entry["type"] = kind
        if name == "linux_banner": entry["constant_data"] = base64.b64encode(banner).decode()
        symbols.setdefault(name, entry)
    return {"metadata": {"linux": {"symbols": [], "types": []}, "producer": {"name": "btf2isf", "version": "0.1.0"}, "format": "6.2.0"}, "base_types": base, "user_types": user, "enums": enums, "symbols": symbols}


if __name__ == "__main__":
    b, s, v, o, out = sys.argv[1:]
    banner = open(v, "rb").read().replace(b"\r", b"").strip() + b"\n\0"
    done = convert(open(b, "rb").read(), open(s, encoding="utf8").read(), banner, json.load(lzma.open(o, "rt", encoding="utf8")))
    with lzma.open(out, "wt", encoding="utf8", preset=1) as f: json.dump(done, f)
    print(out, {k: len(done[k]) for k in ("base_types", "user_types", "enums", "symbols")}, "with a type:", sum("type" in x for x in done["symbols"].values()))
