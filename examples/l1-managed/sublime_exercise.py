"""Synthetic exercise run by the real Sublime Text plugin host."""
import json
import os
import traceback

import sublime


def expect(ok):
    if not ok:
        raise ValueError("unexpected editor result")


def plugin_loaded():
    sublime.set_timeout(lambda: exercise(40), 300)


def exercise(remaining):
    try:
        window = sublime.active_window()
        view = window.active_view() if window else None
        if not (view and view.settings().get("agentcode_l1")) and remaining:
            sublime.set_timeout(lambda: exercise(remaining - 1), 200)
            return
        expect(view.name() == "guard://project/src/sample.c" and view.file_name() is None)
        expect(view.substr(sublime.Region(0, view.size())) == "int main() { return nope; }\n")
        view.run_command("agent_code_check")
        expect(view.get_status("agentcode").endswith("diagnostics 1"))
        view.run_command("select_all")
        view.run_command("insert", {"characters": "int main() { return 0; }\n"})
        view.run_command("agent_code_check")
        expect(view.get_status("agentcode").endswith("diagnostics 0"))
        mapping = sublime.decode_value(sublime.load_resource("Packages/User/Default (OSX).sublime-keymap"))
        expect(mapping[0]["keys"] == ["super+s"] and mapping[0]["context"][0]["key"] == "setting.agentcode_l1")
        view.run_command(mapping[0]["command"])
        expect(view.get_status("agentcode").endswith("version 1"))
        expect(view.substr(sublime.Region(0, view.size())) == "int main() { return 0; }\n")
        view.run_command("agent_code_test")
        expect(view.get_status("agentcode").endswith("2 tests passed"))
        view.run_command("agent_code_stop")
        expect(view.get_status("agentcode").endswith("sealed"))
    except Exception as error:
        lines = [frame.lineno for frame in traceback.extract_tb(error.__traceback__)]
        with open(os.path.join(sublime.packages_path(), "User", "failure.json"), "x") as handle:
            json.dump([type(error).__name__, lines], handle)
        sublime.set_timeout(lambda: sublime.run_command("exit"), 150)
