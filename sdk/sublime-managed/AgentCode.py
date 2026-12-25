"""Loaded only in the managed Sublime Text instance. No workspace paths."""
import json
import os
import socket
import subprocess

import sublime
import sublime_plugin


SESSION = None


def require(ok):
    if not ok:
        raise ValueError("unavailable managed channel")


class Buffer:
    def __init__(self):
        folder = os.path.join(sublime.packages_path(), "User")
        with open(os.path.join(folder, "channel.json"), encoding="utf-8") as file:
            setup = json.load(file)
        self.key = setup["key"]
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(45)
        self.sock.connect(setup["endpoint"])
        self.reader = self.sock.makefile("rb")
        self.sequence = 0
        self.view = None
        self.version = self.saved = None
        self.challenge()

    def close(self):
        self.reader.close()
        self.sock.close()

    def send(self, data):
        wire = json.dumps(data, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode()
        require(len(wire) < 262144)
        self.sock.sendall(wire + b"\n")

    def read(self):
        data = self.reader.readline(262145)
        require(data.endswith(b"\n") and len(data) <= 262144)
        return json.loads(data.decode())

    def challenge(self):
        challenge = self.read()
        require(challenge["event"] == "challenge")
        for path in challenge["files"]:
            try:
                with open(path, "rb"):
                    raise ValueError("raw read allowed")
            except PermissionError:
                pass
        for path in challenge["canaries"]:
            try:
                with open(path, "xb"):
                    raise ValueError("raw write allowed")
            except PermissionError:
                pass
        try:
            with socket.create_connection(("127.0.0.1", challenge["other"]), timeout=1):
                raise ValueError("other endpoint allowed")
        except PermissionError:
            pass
        try:
            subprocess.run(["/usr/bin/true"], check=True, timeout=1)
            raise ValueError("external command allowed")
        except PermissionError:
            pass
        self.send({"checked": challenge["nonce"]})
        ready = self.read()
        require(ready["event"] == "ready" and self.key in ready["files"])
        self.revision = ready["revision"]

    def request(self, op, **args):
        self.sequence += 1
        self.send(dict(action=dict(op=op, **args), revision=self.revision, id=self.sequence))
        reply = self.read()
        require(reply["id"] == self.sequence and reply["revision"] == self.revision + int(reply["ok"]))
        if not reply["ok"]:
            raise ValueError("L1 refused")
        self.revision = reply["revision"]
        return reply["result"]

    def text(self):
        return self.view.substr(sublime.Region(0, self.view.size()))

    def status(self, value):
        self.view.set_status("agentcode", "L1  " + value)
        sublime.status_message("L1  " + value)

    def perform(self, op):
        if op == "reload":
            require(self.saved is None or self.saved == self.view.change_count())
            item = self.request("read", key=self.key)
            require(item["key"] == self.key)
            self.version = item["version"]
            self.absent = item["text"] is None
            value = item["text"] or ""
            self.view.run_command("agent_code_replace", {"data": value})
            require(self.text() == value)
            self.saved = self.view.change_count()
            self.status("version " + str(self.version))
        elif op == "save":
            require(self.version is not None)
            version = self.version
            self.version = None
            self.request("create" if self.absent else "edit", key=self.key, version=version, text=self.text())
            self.saved = self.view.change_count()
            # Acquire the next version explicitly, through a new guarded read.
            self.perform("reload")
        elif op == "check":
            self.send(dict(diagnostics=self.key, text=self.text()))
            count = len(self.read()["issues"])
            self.status("clangd diagnostics " + str(count))
            return count
        elif op == "test":
            require(self.saved == self.view.change_count())
            result = self.request("test")
            self.status(str(result["executed"]) + " tests passed")
        elif op == "stop":
            require(self.saved == self.view.change_count())
            self.request("stop")
            self.status("sealed")
            sublime.set_timeout(lambda: sublime.run_command("exit"), 150)
        else:
            raise ValueError("unknown action")

    def start(self):
        try:
            self.view = sublime.active_window().new_file()
            self.view.set_name("guard://project/" + self.key)
            self.view.set_scratch(True)
            self.view.settings().set("translate_tabs_to_spaces", False)
            self.perform("reload")
            self.view.settings().set("agentcode_l1", True)
        except Exception:
            self.close()
            sublime.status_message("L1 could not open this document")


def plugin_loaded():
    global SESSION
    SESSION = Buffer()
    sublime.set_timeout(SESSION.start, 150)


def plugin_unloaded():
    if SESSION:
        SESSION.close()


class AgentCodeReplaceCommand(sublime_plugin.TextCommand):
    def run(self, edit, data):
        if SESSION and self.view == SESSION.view:
            self.view.replace(edit, sublime.Region(0, self.view.size()), data)


class AgentCodeEvents(sublime_plugin.EventListener):
    def on_window_command(self, window, name, args):
        if SESSION and name in ("save", "save_as", "save_all"):
            if window.active_view() == SESSION.view:
                return ("agent_code_window_save", {})

    def on_text_command(self, view, name, args):
        if SESSION and name in ("save", "save_as", "save_all"):
            if view == SESSION.view:
                return ("agent_code_save", {})


def action(view, name):
    if SESSION and view == SESSION.view:
        try:
            SESSION.perform(name)
        except (ValueError, KeyError, OSError):
            SESSION.status("request refused or disconnected")


class AgentCodeWindowSaveCommand(sublime_plugin.WindowCommand):
    def run(self):
        action(self.window.active_view(), "save")


class AgentCodeSaveCommand(sublime_plugin.TextCommand):
    def run(self, edit):
        action(self.view, "save")


class AgentCodeReloadCommand(sublime_plugin.TextCommand):
    def run(self, edit):
        action(self.view, "reload")


class AgentCodeCheckCommand(sublime_plugin.TextCommand):
    def run(self, edit):
        action(self.view, "check")


class AgentCodeTestCommand(sublime_plugin.TextCommand):
    def run(self, edit):
        action(self.view, "test")


class AgentCodeStopCommand(sublime_plugin.TextCommand):
    def run(self, edit):
        action(self.view, "stop")
