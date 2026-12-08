"""Derive the VM owner's navigation map from the exact W890-SAGE stock Setup."""
import struct
from collections import defaultdict

from verify_baseline import METADATA, english_names, inspect_menus, package_at, require


def profile_from_setup(pe):
    menus = {row["title"]: int(row["form_id"], 16) for row in inspect_menus(pe)}
    package = package_at(pe, "form_package", 2)
    forms = {}
    edges = defaultdict(list)
    scopes = []
    pos = 4
    while pos < len(package):
        opcode, flags = package[pos:pos + 2]
        size = flags & 0x7f
        require(size >= 2 and pos + size <= len(package), "Invalid IFR opcode length")
        owner = scopes[-1] if scopes else None
        if opcode == 0x01:
            form, title = struct.unpack_from("<HH", package, pos + 2)
            require(form not in forms, "Duplicate form ID")
            forms[form] = title
            owner = form
        elif opcode == 0x0f and owner is not None:
            # REF, REF2 and REF3 can have different destinations. Only REF1 is
            # used in the stock protected subtree. Refuse a new encoding there.
            target = struct.unpack_from("<H", package, pos + 13)[0] if size >= 15 else None
            question = struct.unpack_from("<H", package, pos + 6)[0]
            edges[owner].append((question, target, size))
        if opcode == 0x29:
            require(bool(scopes), "Unpaired IFR END")
            scopes.pop()
        elif flags & 0x80:
            scopes.append(owner)
        pos += size
    require(not scopes and pos == len(package), "Unbalanced IFR scopes")

    strings = package_at(pe, "english_package", 4)
    labels = english_names(strings, set(forms.values()))
    titles = {form: labels[token] for form, token in forms.items()}
    tweaker, security = menus["Ai Tweaker"], menus["Security"]

    def unique_title(title):
        ids = [form for form, name in titles.items() if name == title]
        require(len(ids) == 1, "Expected one native form titled " + title)
        return ids[0]

    root, advanced, favorites = map(unique_title, ["Setup", "Advanced", "My Favorites"])
    protected = set()
    todo = [tweaker]
    while todo:
        form = todo.pop()
        if form in protected:
            continue
        protected.add(form)
        for _, target, size in edges[form]:
            require(size == 15 and target in forms, "Unresolved protected navigation target")
            todo.append(target)
    inbound = [(src, question, dest) for src, refs in edges.items() if src not in protected
               for question, dest, _ in refs if dest in protected]
    require(inbound == [(root, 3, tweaker)], "Unexpected stock entry from another form")
    require(len(protected) == 27 and security not in protected, "Unexpected protected subtree")
    return {
        "model": METADATA["model"], "version": METADATA["version"],
        "cap_sha256": METADATA["firmware"]["cap_sha256"],
        "formset_guid": METADATA["setup"]["formset_guid"],
        "root": root, "security": security, "advanced": advanced, "favorites": favorites,
        "tweaker": tweaker, "sample_child": edges[tweaker][0][1],
        "protected_forms": [{"id": form, "title": titles[form]} for form in sorted(protected)],
        "incoming_refs": [{"from": src, "question": question, "to": dest}
                          for src, question, dest in inbound],
    }


def c_profile(profile):
    fields = ("root", "security", "advanced", "favorites", "tweaker", "sample_child")
    lines = ["/* Generated from the checked stock CAP by board_profile.py. */"]
    lines += [f"#define SAGE_{key.upper()} 0x{profile[key]:04x}u" for key in fields]
    values = ", ".join(f"0x{form['id']:04x}u" for form in profile["protected_forms"])
    lines.append("#define SAGE_PROTECTED_FORMS {" + values + "}")
    return "\n".join(lines) + "\n"
