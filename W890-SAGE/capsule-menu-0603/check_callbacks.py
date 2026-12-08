"""Replay the final CAP components with question registration restricted to the factory initializers."""
from collections import Counter
from pathlib import Path
import sys

from unicorn import UC_HOOK_CODE

BOARD = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BOARD / "native-menu-0603"))
from check_selection import AMITSE, SET, UNSUPPORTED, VAR_NAME, PageReplay, factory_owner
from check_factory_session import CONFIG_ACCESS, FORMSET, PACKAGE_LIST, SETUP, FactorySession, registrar_interfaces
from verify_menu import directory
from verify_native import inspect_static, u16
from verify_baseline import digest, require


class FactoryRegistrationOnly(PageReplay):
    def register_fixture(self):
        raise RuntimeError("Host question registration is disabled for the capsule replay")


def original_password_controls(stock_setup, image, browser, spf, interface, callback):
    _, pages = directory(spf)
    rows, = [r for owner, form, _, r in pages if owner == 1 and form == 0x271d]
    named = {u16(spf, row + 12): row for row in rows}
    results = []
    for question in (0x17, 0x18):
        session = FactorySession(stock_setup, browser, menu_image=image)
        session.publish(interface, callback)
        session.populate()
        key = AMITSE + 0x78d64
        observed = []
        def receive(*_):
            descriptor = bytes(session.uc.mem_read(session.reg("RCX") + 32, 64))
            observed.append(u16(descriptor, 12))

        session.uc.hook_add(UC_HOOK_CODE, receive, begin=key, end=key)
        result = session.visible_password(spf, named, input_question=question)
        require(observed == [question] and "unexpected_write" not in session.requests, "Wrong original Enter receiver")
        result["observed_key_receiver_rva"] = hex(key-AMITSE)
        result["entries_at_key_receiver"] = len(observed)
        results.append(result)
    return results


def replay(stock_setup, stock_spf, image, hii, spf, browser):
    interface, callback, registry = factory_owner(image)
    m = FactoryRegistrationOnly(stock_setup, browser, menu_image=image)
    require(m.package_bytes == hii and m.protocols[m.image, PACKAGE_LIST] == m.package_address,
            "Image loader did not expose the extracted PE's HII resource")
    m.publish(interface, callback)
    require(m.requests.count("new_package") == 1 and m.packages[m.hii] == m.driver and
            m.protocols[m.driver, CONFIG_ACCESS] == SETUP+interface and
            bytes(m.uc.mem_read(m.package_address, len(hii))) == hii, "Wrong Setup publication or owner")
    counts_by_caller = Counter()
    registered = set()
    registrar = SETUP + m.op.relative(0xf684, "e8")

    def observe_registration(*_):
        call_site = m.get(m.reg("RSP")) - 5 - SETUP
        counts_by_caller[call_site] += 1
        registered.add(m.reg("RCX") & 0xffff)

    m.uc.hook_add(UC_HOOK_CODE, observe_registration, begin=registrar, end=registrar)
    counts = m.populate()
    require(set(counts_by_caller) == {0x1cbf5, 0xf684, 0x1d07b} and
            registered == set(m.nodes()), "Unexpected source or contents of the factory bindings")
    m.observe_owner(callback)
    focused = m.focus_question(spf)
    events = [m.sample("initial draw", m.draw), m.sample("one Enter", m.press_enter),
              m.sample("ordinary redraw", m.draw), m.sample("second ordinary redraw", m.draw)]
    pressed = events[1]
    require(m.key_calls == 1 and SET not in registered and not registry["set_id_in_compiled_registry"] and
            pressed["setup_phases"] == ["CHANGING", "CHANGED"] and
            pressed["setup_returns"] == [hex(UNSUPPORTED)]*2 and pressed["counter_at_phase_return"] == [0, 0] and
            all(not e["registered_phases"] and e["counter_after"] == 0 for e in events) and
            all(not events[i]["setup_phases"] for i in (0, 2, 3)), "Unexpected selection or redraw result")
    # The ordinary REF and tab still have their factory bindings in the rebuilt SPF.
    proof = inspect_static(stock_setup, stock_spf, browser)
    nav = m.tweaker_entries(spf, proof)
    require(VAR_NAME not in m.variable_reads and "unexpected_write" not in m.requests, "Unexpected credential service")
    return {"publisher": "A5710 Setup from final CAP; same driver for NewPackageList and ConfigAccess",
            "published_hii_sha256": digest(hii), "formset": str(FORMSET), "setup_callback_rva": hex(callback),
            "registration_scope": "three factory post-publication initializers that call the per-question registrar",
            "registrar_rva": hex(registrar-SETUP), "calls_by_factory_callsite_rva":
                {hex(k): count for k, count in counts_by_caller.items()},
            "dynamic_bindings_after_each_initializer": counts, "compiled_bindings": registry["compiled_entries"],
            "set_in_compiled_registry": registry["set_id_in_compiled_registry"],
            "set_in_dynamic_registry": SET in registered, "registrar_interfaces": registrar_interfaces(image),
            "host_registration_enabled": False, "host_registrations": 0, "focused": focused, "key_deliveries": m.key_calls,
            "events": events, "firmware_counter_present": False, "w890_security_action_linked": False,
            "credential_reads": 0, "credential_writes": 0, "original_ai_tweaker_navigation": nav,
            "original_password_controls": original_password_controls(stock_setup, image, browser, spf, interface, callback),
            "test_inputs": "UEFI services, in-memory directories, frame/objects, font, Enter/Esc and empty stock password cache",
            "authenticated_asus_session": False, "complete_browser_booted": False, "hardware_tested": False}
