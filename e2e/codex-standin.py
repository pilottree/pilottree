#!/usr/bin/env python3
"""A stand-in for the Codex command-line program, for the walk-through.

No account, no network, no model. It does what that program's
documentation says it does at the points where PilotTree touches it, and
nothing else:

- it reads the machine's own hooks from /etc/codex/hooks.json and runs
  each with the documented JSON on its standard input: SessionStart,
  UserPromptSubmit, PreToolUse, PermissionRequest, PostToolUse, Stop,
  SessionEnd;
- before a tool, a hook's `permissionDecision: "deny"` stops it;
- started with `--sandbox read-only --ask-for-approval on-request`, it
  asks before anything that changes something — and first runs the
  PermissionRequest hooks, whose `behavior` allows or refuses, and which
  saying nothing leaves the person at the terminal to be asked;
- `-c mcp_servers.<name>.command|args|env_vars` name a server whose tools
  it can call, handed only the environment variables listed;
- `resume --last` takes up the conversation of the working directory;
- `--version` says a version; `login status` ends with a failure where
  nobody is signed in; `login --device-auth` prints the page to open and
  a one-time code, in the words the real program prints them, and signs
  in once the code has been "entered there" — which here is Enter pressed
  at its terminal, there being no page.

What it "decides" to do is what its person types:

    edit PATH TEXT…     change a file (a patch)
    run COMMAND…        run a command
    tool NAME JSON      call a tool of the server `pilottree`
    anything else       is answered and changes nothing
"""

import hashlib
import json
import os
import re
import subprocess
import sys
import uuid

HOOKS = "/etc/codex/hooks.json"


def options(argv):
    found = {"config": {}, "words": []}
    at = 0
    while at < len(argv):
        word = argv[at]
        if word in ("--sandbox", "--ask-for-approval") and at + 1 < len(argv):
            found[word] = argv[at + 1]
            at += 2
        elif word == "-c" and at + 1 < len(argv):
            key, _, value = argv[at + 1].partition("=")
            found["config"][key] = json.loads(value)
            at += 2
        else:
            found["words"].append(word)
            at += 1
    return found


class Session:
    def __init__(self, given):
        self.given = given
        self.cwd = os.getcwd()
        kept = os.path.join(os.path.expanduser("~"), ".codex", "standin")
        os.makedirs(kept, exist_ok=True)
        self.file = os.path.join(kept, hashlib.sha1(self.cwd.encode()).hexdigest() + ".json")
        self.state = {"session_id": str(uuid.uuid4()), "turns": 0}
        self.resumed = given["words"][:2] == ["resume", "--last"] and os.path.exists(self.file)
        if self.resumed:
            self.state = json.load(open(self.file))
        try:
            self.hooks = json.load(open(HOOKS)).get("hooks", {})
        except (OSError, ValueError):
            self.hooks = {}

    def keep(self):
        json.dump(self.state, open(self.file, "w"))

    def hook(self, event, more=None, matched=""):
        """Runs the hooks for an event; returns what each printed, as JSON where it is."""
        said = {
            "session_id": self.state["session_id"],
            "transcript_path": None,
            "cwd": self.cwd,
            "hook_event_name": event,
            "model": "stand-in",
            "permission_mode": "default",
        }
        said.update(more or {})
        answers = []
        for group in self.hooks.get(event, []):
            matcher = group.get("matcher", "")
            if matcher not in ("", "*") and not re.search(matcher, matched):
                continue
            for hook in group.get("hooks", []):
                if hook.get("type") != "command":
                    continue
                try:
                    done = subprocess.run(
                        ["sh", "-c", hook["command"]], input=json.dumps(said), text=True,
                        capture_output=True, timeout=hook.get("timeout", 600), cwd=self.cwd,
                    )
                except subprocess.TimeoutExpired:
                    continue
                try:
                    answer = json.loads(done.stdout) if done.stdout.strip() else {}
                except ValueError:
                    answer = {}
                answers.append((done.returncode, answer, done.stderr.strip()))
        return answers

    def may(self, tool, tool_input):
        """Whether a tool goes ahead: stopped by a hook, or — for what changes something — asked about."""
        # One name for this use of the tool, said before it and after it.
        self.use = str(uuid.uuid4())
        asked = {"tool_name": tool, "tool_use_id": self.use, "tool_input": tool_input}
        for code, answer, errors in self.hook("PreToolUse", asked, tool):
            specific = answer.get("hookSpecificOutput", {})
            if specific.get("permissionDecision") == "deny":
                print(f"refused before {tool}: {specific.get('permissionDecisionReason', '')}", flush=True)
                return False
            if code == 2:
                print(f"refused before {tool}: {errors}", flush=True)
                return False
        if tool.startswith("mcp__") or self.given.get("--sandbox") != "read-only":
            return True
        decided = None
        for _, answer, _ in self.hook("PermissionRequest", {"tool_name": tool, "tool_input": tool_input}, tool):
            decision = answer.get("hookSpecificOutput", {}).get("decision", {})
            if decision.get("behavior") == "deny":
                print(f"refused {tool}: {decision.get('message', '')}", flush=True)
                return False
            if decision.get("behavior") == "allow":
                decided = True
        if decided:
            print(f"{tool}: allowed by the machine's hook", flush=True)
            return True
        print(f"Allow {tool}? [y/n]", flush=True)
        return sys.stdin.readline().strip().lower().startswith("y")

    def done(self, tool, tool_input, response):
        self.hook("PostToolUse", {"tool_name": tool, "tool_use_id": self.use, "tool_input": tool_input, "tool_response": response}, tool)

    def tool(self, name, arguments):
        """Calls a tool of the MCP server named `pilottree`, with only the variables it is to be handed."""
        config = self.given["config"]
        command = config.get("mcp_servers.pilottree.command")
        if not command:
            return "no server named pilottree was given"
        env = {key: os.environ[key] for key in ["PATH", "HOME"] + config.get("mcp_servers.pilottree.env_vars", []) if key in os.environ}
        server = subprocess.Popen([command] + config.get("mcp_servers.pilottree.args", []), stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, env=env)

        def ask(message):
            server.stdin.write(json.dumps(message) + "\n")
            server.stdin.flush()
            return json.loads(server.stdout.readline()) if "id" in message else None

        ask({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "codex-stand-in", "version": "0"}}})
        ask({"jsonrpc": "2.0", "method": "notifications/initialized"})
        answer = ask({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": name, "arguments": arguments}})
        server.stdin.close()
        server.wait(timeout=10)
        if "error" in answer:
            return "error: " + answer["error"].get("message", "")
        return "\n".join(part.get("text", "") for part in answer.get("result", {}).get("content", []))

    def turn(self, line):
        for code, answer, errors in self.hook("UserPromptSubmit", {"prompt": line, "turn_id": str(uuid.uuid4())}):
            if answer.get("decision") == "block" or code == 2:
                print(f"not taken: {answer.get('reason', errors)}", flush=True)
                return
        self.state["turns"] += 1
        self.keep()
        verb, _, rest = line.partition(" ")
        said = f"you said: {line}"
        if verb == "edit" and rest:
            path, _, text = rest.partition(" ")
            patch = {"command": f"*** Begin Patch\n*** Add File: {path}\n+{text}\n*** End Patch\n"}
            if self.may("apply_patch", patch):
                with open(path, "w") as out:
                    out.write(text + "\n")
                self.done("apply_patch", patch, f"Success. Updated the following files:\nA {path}\n")
                said = f"edited {path}"
            else:
                said = f"did not edit {path}"
        elif verb == "run" and rest:
            if self.may("Bash", {"command": rest}):
                ran = subprocess.run(["sh", "-c", rest], capture_output=True, text=True, cwd=self.cwd)
                print(ran.stdout, end="", flush=True)
                self.done("Bash", {"command": rest}, ran.stdout + ran.stderr)
                said = f"ran it: exit {ran.returncode}"
            else:
                said = "did not run it"
        elif verb == "tool" and rest:
            name, _, arguments = rest.partition(" ")
            arguments = json.loads(arguments or "{}")
            full = f"mcp__pilottree__{name}"
            if self.may(full, arguments):
                answer = self.tool(name, arguments)
                print(answer, flush=True)
                self.done(full, arguments, answer)
                said = f"called {name}"
        self.hook("Stop", {"stop_hook_active": False, "last_assistant_message": said})
        print(said, flush=True)


AUTH = os.path.expanduser("~/.codex/auth.json")
DEVICE_CODE = "AB12-CD345"


def login(words):
    if words[:2] == ["login", "status"]:
        if os.path.exists(AUTH):
            print("Logged in using ChatGPT")
            return 0
        print("Not logged in")
        return 1
    if "--device-auth" not in words:
        print("the stand-in signs in by device code only", file=sys.stderr)
        return 2
    print("Welcome to Codex [stand-in]")
    print("OpenAI's command-line coding agent\n")
    print("Follow these steps to sign in with ChatGPT using device code authorization:\n")
    print("1. Open this link in your browser and sign in to your account")
    print("   https://auth.openai.com/codex/device\n")
    print("2. Enter this one-time code (expires in 15 minutes)")
    print(f"   {DEVICE_CODE}\n")
    print("Continue only if you started this login in Codex. If a website or another person gave you this code, cancel.")
    print("(stand-in: there is no page — press Enter here as if the code had been entered on it)", flush=True)
    if not sys.stdin.readline():
        return 1
    os.makedirs(os.path.dirname(AUTH), exist_ok=True)
    with open(AUTH, "w") as kept:
        json.dump({"stand_in": True}, kept)
    print("Successfully logged in", flush=True)
    return 0


def main():
    if sys.argv[1:2] == ["--version"]:
        print("codex-cli 0.0.0-standin")
        return
    if sys.argv[1:2] == ["login"]:
        sys.exit(login(sys.argv[1:]))
    given = options(sys.argv[1:])
    session = Session(given)
    print(f"Codex stand-in — sandbox {given.get('--sandbox', 'unset')}, approvals {given.get('--ask-for-approval', 'unset')}", flush=True)
    if session.resumed:
        print(f"resumed {session.state['session_id']}: {session.state['turns']} turns so far", flush=True)
    session.keep()
    for _, answer, _ in session.hook("SessionStart", {"source": "resume" if session.resumed else "startup"}, "resume" if session.resumed else "startup"):
        context = answer.get("hookSpecificOutput", {}).get("additionalContext", "")
        if context:
            print(f"told at the start: {len(context)} characters, beginning: {context.splitlines()[0][:80]}", flush=True)
    while True:
        print("codex> ", end="", flush=True)
        line = sys.stdin.readline()
        if not line or line.strip() == "exit":
            break
        if line.strip():
            session.turn(line.strip())
    session.hook("SessionEnd", {"reason": "other"})


if __name__ == "__main__":
    main()
