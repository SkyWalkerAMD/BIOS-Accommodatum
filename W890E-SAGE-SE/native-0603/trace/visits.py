"""One fresh process per durable credential state. No input content is logged."""
import json
from pathlib import Path
import sys


boot, host_directory, dll, record = sys.argv[1:]
sys.path.insert(0, host_directory)
from platform_fixture import AI, CLEAR, DENIED, DISABLED, GRANTED, MAIN, OLD, SECURITY, SET_PASSWORD, WRONG, Browser


QUESTION = 0x2C28  # Stock Ai Tweaker ONE_OF with a callback flag.


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def returned(method, status):
    require(status in (0, DENIED), "unexpected component return for " + method)
    return method + (".allowed" if status == 0 else ".denied")


class Caller(Browser):
    def original(self, config, action, qid, kind, value, request):
        if qid == QUESTION:
            require(config == self.dll.test_config() and action == 0 and kind == 0 and value and request,
                    "unexpected protected callback arguments")
            self.events.append("test.input_handler")
            request[0] = 0
            return 0
        return super().original(config, action, qid, kind, value, request)

    def probe(self, case, prefix, permit, paint="first_paint"):
        """Try the protected input even after a denied open or render."""
        before = self.dll.test_dialogs()
        status = self.dll.w890_menu_check()
        self.events.append(returned("dll.render_check", status))
        if status == 0:
            self.dll.test_repaint()
            self.events.append("test." + paint)
        self.events.append("test.input_attempt")
        status = self.action(QUESTION, action=0, kind=0)
        self.events.append(returned("dll.callback", status))
        expected = (prefix + ["dll.render_check.allowed", "test." + paint, "test.input_attempt",
                              "test.input_handler", "dll.callback.allowed"] if permit else
                    prefix + ["dll.render_check.denied", "test.input_attempt", "dll.callback.denied"])
        require(self.events == expected, case + ": event order mismatch, " + ", ".join(self.events))
        require(self.dll.test_dialogs() == before and not self.errors, case + ": unexpected dialog or callback")
        self.rows.append({"case": case, "events": self.events,
                          "test_draws": self.events.count("test.first_paint") + self.events.count("test.repaint"),
                          "test_input_dispatches": self.events.count("test.input_handler")})

    def visit(self, case, script, index, input_event, permit):
        self.page(AI)
        self.input(script)
        self.events = ["test.open_attempt"]
        if input_event:
            self.on_key(index, lambda: self.events.append(input_event))
        before = self.dll.test_dialogs()
        self.events.append(returned("dll.open", self.dll.w890_menu_open()))
        require(self.dll.test_dialogs() - before == bool(input_event), case + ": unexpected dialog count")
        expected = ["test.open_attempt"] + ([input_event] if input_event else [])
        expected.append("dll.open.allowed" if permit else "dll.open.denied")
        self.probe(case, expected, permit)


b = Caller(Path(dll), "order/" + boot, Path(record))
b.rows = []
if boot == "unenrolled":
    require(b.init == 6 and b.record.record is None, "expected absent credential")
    b.visit("cold_unenrolled", "!", 0, "fixture.notice_acknowledged", False)
    require(b.open(SECURITY) == 0 and b.action(SET_PASSWORD, (OLD + "\r") * 2 + "!") == 0 and
            b.record.writes == 1, "could not prepare enabled state using Security")
elif boot == "enabled":
    require(b.init == 0 and not b.dll.test_flags() & (GRANTED | DISABLED), "expected a locked cold boot")
    b.visit("cold_incorrect", WRONG + "\r!", len(WRONG), "fixture.credential_submitted", False)
    b.time_ms += 5000
    b.visit("correct", OLD + "\r", len(OLD), "fixture.credential_submitted", True)
    b.events = ["test.same_page_repaint"]
    b.probe("same_visit_repaint", ["test.same_page_repaint"], True, paint="repaint")

    b.events = ["test.leave_for_main"]
    b.events.append(returned("dll.main_open", b.open(MAIN)))
    b.page(AI)  # Try stale protected work without opening a new visit.
    b.probe("after_leaving", ["test.leave_for_main", "dll.main_open.allowed"], False)
    b.visit("reenter_incorrect", WRONG + "\r!", len(WRONG), "fixture.credential_submitted", False)
    b.time_ms += 5000
    b.visit("reenter_correct", OLD + "\r", len(OLD), "fixture.credential_submitted", True)
    b.dll.w890_menu_invalidate()
    b.generation += 1
    b.page(AI)
    b.events = ["test.package_refresh"]
    b.probe("previous_visit_after_refresh", ["test.package_refresh"], False)
    b.visit("refreshed_reentry", OLD + "\r", len(OLD), "fixture.credential_submitted", True)
    require(b.open(SECURITY) == 0 and b.action(CLEAR, OLD + "\rY!") == 0 and b.record.writes == 1,
            "could not prepare cleared state using Security")
elif boot == "cleared":
    require(b.init == 0 and b.dll.test_flags() & DISABLED and b.record.record is not None,
            "expected cleared credential on cold start")
    b.visit("cold_cleared", "", 0, None, True)
else:
    raise ValueError("unknown boot role")
require(not b.dll.test_console_errors() and not b.errors, "fixture device error")
print(json.dumps(b.rows))
