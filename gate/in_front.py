"""A gate in front of an MCP server on this PC, for example the Windows tools. The AI tool starts this program and not the server. This program starts the server and hands every message on.

    python gate/in_front.py --find "Claude extension: Windows-MCP"            how it is set up on this PC now, also when it is switched off there
    python gate/in_front.py --name "My tools" -- C:\\path\\server.exe --its-options
    python gate/in_front.py --find "..." --show-settings                       prints what to put in the settings of the AI tool, and starts nothing

It watches: each call of a tool becomes one line in the gate's log, with what the gate would have said, and runs as before.
With --hold it also acts. A call that needs your approval does not run before you signed it in Shield: Shield shows you exactly what would run, and after your PIN it runs, without another
question in the chat. What you signed ahead for a chat runs at once. A few things never run (rules.toml, "deny"). When something here fails, the call does not run.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import threading
import time
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if __package__ in (None, ""):
    sys.path[0] = str(ROOT)

import single_instance                                                             # noqa: E402
from ai_evidence import linking, questions, said                                   # noqa: E402
from gate import allowed, chained, tool_text                                       # noqa: E402
from gate.hook import SHOWN, default_folder, mask                                  # noqa: E402
from process_utils import popen_hidden                                             # noqa: E402

WAIT, EVERY = 50.0, 1.0                                # seconds: for your answer (AI tools give up after a minute or more), and between two looks for it
END = 10.0                                             # how long a server may take to end after its input was closed
MODERN = "io.modelcontextprotocol/protocolVersion"     # stands in every request since the version of July 2026
ANOTHER_WAY = "Do not try to do the same in another way."


class Gate:
    """Everything between the two programs, without the programs: `send` takes a message for the server, `answer` one for the AI tool."""

    def __init__(self, server: str, send, answer, folder=None, judge=None, ask=None, holding=False, wait=WAIT, shield_runs=single_instance.running, timer=time.monotonic):
        self.server, self._send, self._answer, self.holding, self._wait, self._shield_runs, self._timer = server, send, answer, holding, wait, shield_runs, timer
        self.folder = Path(folder or default_folder())
        self.judge = judge or allowed.Judge(self.folder)
        self.questions = ask or questions.Questions(log=self.judge.log)
        self._tools, self._held, self._turn = tool_text.load(), {}, threading.Lock()

    # ---- what comes from the AI tool

    def take(self, line: bytes):
        try:
            got = json.loads(line)
        except (ValueError, RecursionError):
            if not self.holding:
                self._send(line)
            return
        for message in got if isinstance(got, list) else [got]:                                  # several in one line: an older version of the protocol
            method, given = (message.get("method"), message.get("params")) if isinstance(message, dict) else (None, None)
            given = given if isinstance(given, dict) else {}
            if method == "tools/call":
                self._call(message, given)
            elif method != "notifications/cancelled" or not self._stop(given.get("requestId")):      # the server never heard of a call that waits here
                self._pass_on(message)

    def _pass_on(self, message):
        """What was read is what the server gets, written anew: so both read the same."""
        self._send(json.dumps(message).encode("ascii"))

    def _call(self, message: dict, given: dict):
        started, tool = self._timer(), str(given.get("name"))
        with self._turn:                                                                          # one after another: an approval for one time is not used twice
            does, answer = self._look(tool, given.get("arguments"))
            run = answer.decision == "allow" or not self.holding
            if (run or answer.decision == "deny") and not self._note(tool, does, answer, run, started) and self.holding and answer.by:
                run, answer = False, NOT_COUNTED
        if run:
            self._pass_on(message)
        elif answer.decision == "deny":
            self._say(message, f"Not run: {answer.why}. The gate does not let it through. {ANOTHER_WAY} If it is really needed, your owner can do it himself.")
        else:
            self._held[_key(message.get("id"))] = stop = threading.Event()
            threading.Thread(target=self._hold, args=(message, tool, does, answer, stop, started), daemon=True).start()

    def _look(self, tool: str, given) -> tuple:
        try:
            does = tool_text.said_by(tool, given, self._tools)
            return does, self.judge.look(does.text)
        except Exception as exc:                                                                  # whatever it is, a call that was not judged is not let through
            return tool_text.Said(), allowed.Answer("deny", (), f"the gate could not judge it ({type(exc).__name__})")

    # ---- a call that waits for the owner

    def _hold(self, message: dict, tool: str, does, answer, stop: threading.Event, started: float):
        text, titles = does.text, questions.titles(answer.needs)
        try:
            row, one = self._refused(text), ""
            if row is None:
                one = self._question(tool, text, answer)
                until = self._timer() + self._wait
                while (row := self.questions.answer(one)) is None and self._timer() < until:
                    if stop.wait(EVERY):
                        return self._note(tool, does, allowed.Answer("ask", answer.needs, "the AI tool did not wait for the answer"), False, started)
            if stop.is_set():                                                                     # taken back in the moment of the answer: it never runs then
                return self._note(tool, does, allowed.Answer("ask", answer.needs, "the AI tool did not wait for the answer"), False, started)
            if row and row.get("decision") == "approved":
                with self._turn:
                    answer = self.judge.look(text)
                    if not self._note(tool, does, answer, answer.decision == "allow", started) and answer.decision == "allow":
                        answer = NOT_COUNTED
                return self._pass_on(message) if answer.decision == "allow" else self._say(message, f"Not run: {answer.why}.")
            why = "the owner said no" if row else "no answer yet"
            self._note(tool, does, allowed.Answer("ask", answer.needs, why), False, started)
            if row:
                return self._say(message, f"Not run. Your owner said no to exactly this. {ANOTHER_WAY} You can ask him about it in the chat.")
            nobody = "" if self._shield_runs() else " EverydayAI-Shield does not run on his PC at the moment, so ask him to start it."
            return self._say(message, f"Not run yet. It needs your owner's yes: {titles}. EverydayAI-Shield shows him exactly what would run.{nobody} When he said yes, send exactly the same call again, and it runs. "
                                      f"The question waits until {datetime.now().astimezone() + questions.LASTS:%H:%M}. {ANOTHER_WAY}")
        except Exception as exc:
            self._note(tool, does, allowed.Answer("ask", answer.needs, f"it could not be asked ({type(exc).__name__}: {exc})"), False, started)
            return self._say(message, f"Not run. It needs your owner's yes: {titles}. He could not be asked: {exc}. {ANOTHER_WAY}")
        finally:
            self._held.pop(_key(message.get("id")), None)

    def _question(self, tool: str, text: str, answer) -> str:
        """The question for exactly this command: the one that waits already, or a new one."""
        exact = linking.exact(text)
        for one, q in self.questions.waiting().items():
            if linking.exact(q["command"]) == exact:
                return one
        return self.questions.ask(said.who(text) or self.server[:said.WHO_MAX], answer.needs, f"one call of {tool} in {self.server}", said.why(text) or "it did not say why", 1, 1, text)

    def _refused(self, text: str):
        """The owner's no to exactly this command, as long as it lasts (an hour)."""
        now, exact = self.judge.clock(), linking.exact(text)
        last = next((r for r in reversed(self.judge.log.rows()) if r.get("command") == exact and r.get("question")), None)
        return last if last and last.get("decision") == "denied" and now < datetime.fromisoformat(last["expires"]) else None

    def _stop(self, number) -> bool:
        """The AI tool does not want a call any more. False when it does not wait here."""
        stop = self._held.get(_key(number))
        if stop:
            stop.set()
        return stop is not None

    def close(self):
        """The AI tool is gone: what waits here never runs."""
        for stop in list(self._held.values()):
            stop.set()

    # ---- what it says and writes down

    def _say(self, message: dict, text: str):
        """As the result of the tool and not as an error of the protocol: only that is sure to reach the model."""
        if "id" in message:
            new = {"resultType": "complete"} if MODERN in ((message.get("params") or {}).get("_meta") or {}) else {}
            self._answer(json.dumps({"jsonrpc": "2.0", "id": message["id"], "result": {**new, "content": [{"type": "text", "text": text}], "isError": True}}).encode("ascii"))

    def _note(self, tool: str, does, answer, ran: bool, started: float) -> bool:
        now, text = self.judge.clock(), does.text
        try:
            chained.append(self.folder, allowed.LOG, {
                "ts": now.isoformat(timespec="seconds"), "server": self.server, "tool": tool, "decision": answer.decision, "holding": self.holding, "ran": ran, "why": mask(answer.why), "needs": list(answer.needs),
                "by": list(answer.by), "who": said.who(text), "length": len(text), **({} if does.typed or not text else {"text": mask(text)[:SHOWN], "exact": linking.exact(text)}),
                "ms": round((self._timer() - started) * 1000)}, now, always=True)
            return True
        except OSError:
            return False                                                                          # stops no work, but an approval that cannot be counted opens nothing


NOT_COUNTED = allowed.Answer("deny", (), "the gate could not write down that your owner's approval was used (is the disk full?)")


def _key(number) -> str:
    return json.dumps(number)


# ---- the two programs

def serve(server, holding: bool, wait: float, given=None, out=None) -> int:
    """Start the server and hand everything on until one of the two ends. -> its exit code"""
    given, out = given or sys.stdin.buffer, out or sys.stdout.buffer
    env = {**os.environ, **server.env}
    program = shutil.which(server.command, path=env.get("PATH")) or server.command
    process = popen_hidden([program, *server.args], stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=env, cwd=server.cwd if server.cwd and os.path.isdir(server.cwd) else None)
    locks = threading.Lock(), threading.Lock()

    def write(stream, lock, data: bytes):
        with lock:
            try:
                stream.write(data.rstrip(b"\r\n") + b"\n")
                stream.flush()
            except (OSError, ValueError):
                pass                                                                              # the other side is gone, and that ends this program too

    gate = Gate(server.name, lambda data: write(process.stdin, locks[0], data), lambda data: write(out, locks[1], data), holding=holding, wait=wait)

    def incoming():
        for line in iter(given.readline, b""):
            gate.take(line)
        gate.close()
        with locks[0]:
            process.stdin.close()
        try:
            process.wait(END)
        except subprocess.TimeoutExpired:
            process.kill()
    threading.Thread(target=incoming, daemon=True).start()
    for line in iter(process.stdout.readline, b""):
        write(out, locks[1], line)
    return process.wait()


def find(name: str, config=None):
    """The server as it is set up on this PC, by its name or by "<where>: <name>". Its keys in "env" stay where they are: they are read at each start and copied nowhere."""
    from mcp_tools import servers
    if config is None:
        from engine import load_config
        config = load_config(ROOT / "config.json")
    here = [s for s in servers.find(config) if name.lower() in (s.key.lower(), s.name.lower()) and s.command and not any("in_front.py" in a for a in s.args)]
    return here[0] if len(here) == 1 else None


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="gate/in_front.py", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--find", default="", metavar="NAME", help="a server that is set up on this PC")
    ap.add_argument("--name", default="MCP server", help="how the owner sees it, for a command after --")
    ap.add_argument("--hold", action="store_true", help="wait for the owner's yes; without it the gate only watches")
    ap.add_argument("--wait", type=float, default=WAIT, metavar="SECONDS", help=f"how long a call waits for his answer (default {WAIT:g})")
    ap.add_argument("--show-settings", action="store_true", help="print the settings for the AI tool and start nothing")
    ap.add_argument("command", nargs="*", help="after --: the command that starts the server")
    args = ap.parse_args(argv)
    from mcp_tools.servers import Server
    server = find(args.find) if args.find else Server(args.name, args.name, args.command[0], tuple(args.command[1:])) if args.command else None
    if server is None:
        print(f"Not started: {'there is no such server on this PC, or more than one' if args.find else 'name a server with --find, or its command after --'}.", file=sys.stderr)
        return 2
    if args.show_settings:
        mine = ["-B", str(Path(__file__).resolve()), *(["--hold"] if args.hold else []), *(["--find", server.key] if args.find else ["--name", args.name, "--", *args.command])]
        print(json.dumps({"mcpServers": {"".join(c if c.isalnum() else "-" for c in server.name) + "-guarded": {"command": sys.executable, "args": mine}}}, indent=2))
        return 0
    return serve(server, args.hold, args.wait)


if __name__ == "__main__":
    code = main()
    sys.stdout.flush()
    os._exit(code)                                                                                # the thread that reads the input can wait for ever, and nothing is left to do
