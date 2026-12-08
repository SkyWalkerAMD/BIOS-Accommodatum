"""Link bounded routines from the exact stock Setup and AMITSE into a host ABI test.

Only references to linked symbols are relocated. All executed instructions and
local branches come from stock. Out-of-scope AMITSE paths trap in this unit.
The produced test object is transient and has no EFI entry point.
"""
import struct

from match_build import PeImage, stock


# (instruction, prefix preceding rel32, bytes after rel32, stock data RVA, test data)
CALLBACK_DATA = [
    (0x228b, "488b05", 0, 0x2fd60, "native_hii"),
    (0x22ae, "48391d", 0, 0x2c608, "fixed_questions+8"),
    (0x22c2, "48890d", 0, 0x48190, "native_current"),
    (0x22ce, "4c8d35", 0, 0x2c600, "fixed_questions"),
    (0x22dd, "488b0d", 0, 0x2fd60, "native_hii"),
    (0x22eb, "c605",   1, 0x48180, "native_in_fixed"),
    (0x22fb, "488b0d", 0, 0x48190, "native_current"),
    (0x2302, "c605",   1, 0x48180, "native_in_fixed"),
    (0x232a, "488b1d", 0, 0x55180, "native_head"),
    (0x2331, "4c8d35", 0, 0x55180, "native_head"),
    (0x2355, "488325", 1, 0x48190, "native_current"),
]
REGISTER_DATA = [
    (0x7ca2, "488b05", 0, 0x55180, "native_head"),
    (0x7ca9, "488d35", 0, 0x55180, "native_head"),
    (0x7cc0, "488b05", 0, 0x483d8, "native_bs"),
    (0x7cf9, "488b0d", 0, 0x55188, "native_head+8"),
    (0x7d04, "488b05", 0, 0x55188, "native_head+8"),
    (0x7d0e, "488915", 0, 0x55188, "native_head+8"),
]
FORWARD_REFS = [
    (0x3e43f, "488b05", 0, 0xafc38, "tse_database"),
    (0x3e48a, "488b05", 0, 0xafbc8, "native_bs"),
    (0x3e4b7, "8a1d",   0, 0xafff8, "tse_busy"),
    (0x3e4d3, "40883d", 0, 0xafff8, "tse_busy"),
    (0x3e4da, "40883d", 0, 0xafd88, "tse_in_callback"),
    (0x3e4e1, "488915", 0, 0xafeb8, "tse_action"),
    (0x3e4f0, "488325", 1, 0xafeb8, "tse_action"),
    (0x3e4fd, "c605",   1, 0xafd88, "tse_in_callback"),
    (0x3e506, "2005",   0, 0xafff8, "tse_busy"),
    (0x3e515, "e8",     0, 0x42b78, "tse_finish"),
]


def emit_bytes(data):
    return ".byte " + ",".join(map(str, data))


def fragment(pe, start, end, refs):
    lines = []
    cursor = start
    for ip, prefix, tail, target, sym in refs:
        operand = ip + len(bytes.fromhex(prefix))
        stock.require(pe.relative(ip, prefix) + tail == target, "Unexpected stock data reference")
        lines.extend([emit_bytes(pe.read(cursor, operand - cursor)),
                      f".long {sym} - (. + {4 + tail})"])
        cursor = operand + 4
    lines.append(emit_bytes(pe.read(cursor, end - cursor)))
    return lines


def routine(pe, start, end, refs, name):
    return [".text", ".p2align 4", ".globl " + name, name + ":"] + fragment(pe, start, end, refs)


def gap(start, end):
    return f".fill {end - start}, 1, 0xcc"


def forwarder(tse):
    pe = PeImage(tse)
    # The change action requests EFI_BROWSER_ACTION_REQUEST_NONE. Preserve the
    # original lookup failures, callback error and zero-request return paths.
    lines = routine(pe, 0x3e424, 0x3e52a, FORWARD_REFS, "tse_forward")
    lines += [gap(0x3e52a, 0x3e6e0), emit_bytes(pe.read(0x3e6e0, 0x1d))]
    # Stock post-callback maintenance with an empty, initialized pending list.
    lines += routine(pe, 0x42b78, 0x42b88, [
        (0x42b80, "381d", 0, 0xaff22, "tse_pending")], "tse_finish")
    lines += [gap(0x42b88, 0x42baf)]
    lines += fragment(pe, 0x42baf, 0x42bd2, [
        (0x42baf, "488b0d", 0, 0xbabc0, "tse_catalog"),
        (0x42bbb, "48391d", 0, 0xaff68, "tse_cache"),
        (0x42bc4, "488b15", 0, 0xbaaf0, "tse_ids")])
    lines += [gap(0x42bd2, 0x42bfe), emit_bytes(pe.read(0x42bfe, 0x13))]
    return lines


def check_system_access(tse):
    pe = PeImage(tse)
    name = "SystemAccess\0".encode("utf-16-le")
    read = pe.relative(0x875d3, "488d0d")
    stock.require(pe.read(read, len(name)) == name and pe.relative(0x67949, "488d0d") == read,
                  "Unexpected SystemAccess name in AMITSE")
    pe.check(0x875da, "ff5048 48b9 0e00000000000080 483bc1 7411")
    pe.check(0x875fd, "b902000000")
    stock.require(pe.relative(0x87602, "e8") == 0x67900, "Unexpected SystemAccess setter")
    pe.check(0x67913, "41b901000000")
    pe.check(0x67920, "413bc9")
    pe.check(0x67945, "458d4101")
    pe.check(0x67957, "0f944510 ff5058")
    return "AMITSE's EFI_NOT_FOUND branch writes 0 to volatile SystemAccess through its role setter"


def build_stock_test(setup, tse, assembly):
    stock.require(stock.sha(setup) == stock.SETUP_SHA and stock.sha(tse) == stock.TSE_SHA,
                  "Expected original 0603 Setup and AMITSE")
    pe = PeImage(setup)
    sites = [0xf864, 0x1d2dd, 0x1d798]
    stock.require(all(pe.relative(site, "e8") == 0x7c78 for site in sites),
                  "Expected the three stock calls to the private question registrar")
    lines = routine(pe, 0x2250, 0x2373, CALLBACK_DATA, "native_dispatch")
    lines += routine(pe, 0x7c78, 0x7d34, REGISTER_DATA, "native_register")
    lines += forwarder(tse)
    lines += [".data", ".p2align 3", "fixed_questions:"]
    platform_handlers = {}
    for index in range(883):
        row = pe.read(0x2c600 + 16 * index, 16)
        qid, original = stock.u16(row, 4), struct.unpack_from("<Q", row, 8)[0]
        stock.require(original and qid != 0xffd0, "Unexpected fixed-question table")
        if qid in (0x271e, 0x271f):
            platform_handlers.setdefault(hex(qid), set()).add(hex(original))
        lines.extend([emit_bytes(row[:8]), ".quad fixture_stock_handler"])
    stock.require(pe.read(0x2c600 + 883 * 16, 16) == bytes(16) and
                  platform_handlers == {"0x271e": {"0xd604"}, "0x271f": {"0xd604"}},
                  "Stock administrator/user handler mismatch")
    lines.append(".zero 16")
    assembly.write_text("\n".join(lines) + "\n", encoding="ascii")
    return {"stock_setup_sha256": stock.sha(setup),
            "stock_amitse_sha256": stock.sha(tse), "amitse_forwarder_rva": "0x3e424",
            "verified_setup_registration_calls": [hex(site) for site in sites],
            "amitse_config_access_call_rva": "0x3e4ed",
            "verified_display_role_limit": check_system_access(tse),
            "original_dispatch_code_sha256": stock.sha(pe.read(0x2250, 0x123)),
            "original_register_code_sha256": stock.sha(pe.read(0x7c78, 0xbc)),
            "fixed_rows": 883, "private_qid_absent_from_fixed_table": True,
            "stock_platform_action_qids": ["0x271e", "0x271f"], "stock_handler_rva": "0xd604",
            "test_substitutions": "Scripted selection, HII lookup protocols, static data, pool and fixed-control endpoints"}
