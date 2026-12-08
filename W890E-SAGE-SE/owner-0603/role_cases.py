"""Exercise the existing 0603 owner guard with explicit, simulated lifecycle events."""
import json
from pathlib import Path
import sys

base, tests, dll, record = map(Path, sys.argv[1:])
sys.path[:0] = [str(base / "tests/host"), str(tests)]
from cases import change, enter
from fixture_record import seed
from platform_fixture import AI, DENIED, MAIN, NEW, OLD, SECURITY, SET_PASSWORD, U64, Browser


def main():
    original = seed(True, OLD)
    record.write_bytes(original)
    browser = Browser(dll, "owner-lifecycle", record)
    browser.dll.test_login.argtypes = [U64]
    browser.dll.test_login.restype = None
    browser.expect("Existing A loaded at startup", browser.init == 0)

    for label, login, page_privilege in [("User", 0, False), ("Unconfirmed identity", 0, True)]:
        browser.page(SECURITY, manage=page_privilege)
        browser.dll.test_login(login)
        dialogs = browser.dll.test_dialogs()
        browser.expect(label + " cannot open change or write B",
                       browser.action(SET_PASSWORD) == DENIED and browser.dll.test_dialogs() == dialogs and
                       browser.record.writes == 0 and browser.record.record == original)

    browser.page(SECURITY)
    browser.dll.test_login(11)
    dialogs = browser.dll.test_dialogs()
    browser.expect("A callback for the change QID while another control is selected is denied",
                   browser.action(SET_PASSWORD, selected=0x271e) == DENIED and
                   browser.dll.test_dialogs() == dialogs and browser.record.writes == 0)

    def lose_user():
        browser.dll.test_login(0)
        browser.page(SECURITY, manage=False)
        browser.dll.test_select(SET_PASSWORD)

    def leave_return():
        browser.dll.w890_menu_invalidate()
        browser.page(MAIN)
        browser.page(SECURITY)
        browser.dll.test_select(SET_PASSWORD)

    def refresh():
        browser.generation += 1
        browser.page(SECURITY)
        browser.dll.test_select(SET_PASSWORD)

    cases = [("Logout", lambda: browser.dll.test_login(0)), ("Switch to User", lose_user),
             ("Different admin login", lambda: browser.dll.test_login(12)),
             ("Change selection in Security", lambda: browser.dll.test_select(0x271e)),
             ("Leave Security", lambda: browser.page(MAIN)), ("Leave and return with owner close event", leave_return),
             ("Refresh same HII handle", refresh)]
    for label, revoke in cases:
        browser.page(SECURITY)
        browser.dll.test_login(11)
        fired = []

        def during_old_record_read():
            fired.append(True)
            revoke()
            browser.dll.test_repaint()

        # The real commit adapter rechecks ownership after this GetVariable
        # and immediately before it is allowed to call SetVariable.
        browser.record.on_get = during_old_record_read
        status = browser.action(SET_PASSWORD, change(OLD, NEW))
        browser.expect(label + " during pre-write GetVariable prevents SetVariable and success",
                       fired == [True] and status == DENIED and browser.record.writes == 0 and
                       "Done." not in browser.dll.test_text() and browser.record.record == original)
        browser.expect(label + " leaves A usable on a new component visit", browser.open(AI, enter(OLD)) == 0)
    print(json.dumps(browser.finish()))


if __name__ == "__main__":
    main()
