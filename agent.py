#!/usr/bin/env python3
"""The KOSMOS porting agent.

A local model, a plan, and a lot of patience.  It reads the plan, picks the next
piece of work, edits the tree, builds, boots, looks at what the machine printed,
and writes down what happened.  Then it does it again, for as long as it takes.

# Why it is shaped like this

The model is small - four billion parameters - and its context is finite.  Both
of those shape every decision here:

* **The plan lives on disk, not in the prompt.**  A list of two hundred tasks does
  not fit in a context that also has to hold source code, so the agent reads only
  the few tasks it is about to do and writes their state back to
  `AGENT-STATE.json`.  Nothing is remembered between runs except what was written
  down.

* **Notes live in `AGENT-logs.md`, and they are short.**  One line per event with
  a timestamp.  This is the agent's memory across sessions: when it starts, it
  reads the tail of that file to know where it is.  It is also the only thing a
  human can use to see whether a week of unattended work went anywhere.

* **Every change is verified by building and booting.**  A small model that is
  allowed to claim success without proof will claim it.  So the loop is: edit,
  build, run, and only believe the parts the machine agreed with.  A change that
  does not build is reverted.

* **A step is small.**  One task, one file at a time, one build.  A model that is
  asked for too much at once produces something that is wrong in several ways at
  once, and the failures are then indistinguishable.

# What it is not

It is not a substitute for judgement.  It cannot decide that a plan is wrong; it
can notice that a task keeps failing and write that down.  The plan is the design
and the agent is the labour, which is why the plan is a file in the repository
that a person can edit.

# Running it

    ./agent.py                  # work until the goal is met, or for ever
    ./agent.py --once           # one task, then stop
    ./agent.py --status         # what has been done, what is next
    ./agent.py --task 12        # do a specific task
    ./agent.py --dry-run        # say what it would do, change nothing

It expects `ollama` on the local machine with the model named in `MODEL`, and
`docker` for the build.  Everything it does is logged to `AGENT-logs.md` and to
`AGENT-run.log`.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import time
import traceback
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

#: The repository the agent works in.
ROOT = Path(__file__).resolve().parent

#: The model.  A local Ollama model, four billion parameters, which is what fits
#: on the machine this runs on.
MODEL = os.environ.get("KOSMOS_AGENT_MODEL", "qwen-3.8-3d-context:latest")

#: Where Ollama listens.
OLLAMA = os.environ.get("KOSMOS_OLLAMA", "http://127.0.0.1:11434")

#: The docker image the build runs in.
IMAGE = os.environ.get("KOSMOS_BUILD_IMAGE", "kosmos-builder:latest")

#: How long one model call may take.  A small model on a busy machine is slow, and
#: a timeout that is too short turns slowness into a spurious failure.
REQUEST_TIMEOUT = int(os.environ.get("KOSMOS_AGENT_TIMEOUT", "900"))

#: How long one build may take.  A clean build of the whole tree is minutes.
BUILD_TIMEOUT = int(os.environ.get("KOSMOS_BUILD_TIMEOUT", "3600"))

#: How many tokens the model may produce in one answer.  Small on purpose: a long
#: answer from a small model is usually a long wrong answer.
MAX_TOKENS = int(os.environ.get("KOSMOS_AGENT_MAX_TOKENS", "2048"))

#: The model's context window.  Ollama is told to keep the prompt inside this.
NUM_CTX = int(os.environ.get("KOSMOS_AGENT_NUM_CTX", "16384"))

#: How many attempts a task gets before it is marked stuck and the agent moves on.
#: Three: one to fail in an obvious way, one to fail in a subtle way, and one to
#: convince the agent that the task needs a person.
MAX_ATTEMPTS = 3

#: How many model calls one task may take.
#:
#: Separate from `MAX_ATTEMPTS`, and much larger, because reading is not failing:
#: a model that wants to see four files before writing one is being careful, not
#: going round in circles.  Conflating the two made the first real run give up
#: after five reads with the task untouched.
MAX_STEPS = 24

#: The files the agent must never modify.  The plan, the notes and the agent
#: itself: an agent that can rewrite its own instructions is an agent that will.
PROTECTED = {
    "agent.py",
    "AGENT-PLAN.md",
    "AGENT-logs.md",
    "AGENT-STATE.json",
    "Dockerfile",
}

#: The contents of every file written in this session, so a failed build can put
#: them back.  Keyed by path; a `None` value means the file did not exist before.
BACKUPS: dict[str, str | None] = {}

#: Files the model has read this session.  A file it has not read is a file it
#: cannot write, because writing it would mean guessing at everything else in it.
READ: set[str] = set()

#: Files larger than this are not sent to the model.  A small model cannot read a
#: thousand line file usefully, and the attempt costs the whole context.
MAX_FILE_BYTES = 60_000

#: How many characters of a build log are shown to the model.  The tail is what
#: matters: the last error is the one to fix.
LOG_TAIL = 3_000

LOGS = ROOT / "AGENT-logs.md"
STATE = ROOT / "AGENT-STATE.json"
PLAN = ROOT / "AGENT-PLAN.md"
RUN_LOG = ROOT / "AGENT-run.log"

#: Set by `--dry-run`.  Read by `save_state`, so that a dry run changes nothing
#: on disk at all.
DRY_RUN = False

#: The goal.  Supermium opening a web page is the last thing checked, not the
#: first thing worked on: it cannot work until the system under it does.
GOAL = "Supermium launches and loads a web page"


def now() -> str:
    """The current time, as the notes record it."""
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------


def note(message: str, *, kind: str = "") -> None:
    """Write one line to the notes and to the run log.

    The notes are the agent's memory: they are read back at the start of the next
    session, so they have to be short, timestamped, and about things that matter.
    A note that says "working on task 12" is worth less than one that says "task
    12 failed twice, the second time because the linker cannot find mingw".
    """
    prefix = f"{kind} " if kind else ""
    line = f"- `{now()}` {prefix}{message}"
    try:
        with LOGS.open("a", encoding="utf-8") as handle:
            handle.write(line + "\n")
    except OSError:
        pass
    print(line, flush=True)
    try:
        with RUN_LOG.open("a", encoding="utf-8") as handle:
            handle.write(f"[{now()}] {prefix}{message}\n")
    except OSError:
        pass


def recent_notes(count: int = 25) -> str:
    """The last few notes, for the model's memory of where it is."""
    if not LOGS.is_file():
        return "(no notes yet)"
    lines = [line for line in LOGS.read_text(encoding="utf-8").splitlines() if line.startswith("- `")]
    return "\n".join(lines[-count:]) if lines else "(no notes yet)"


# ---------------------------------------------------------------------------
# The plan
# ---------------------------------------------------------------------------


@dataclass
class Task:
    """One piece of work from the plan."""

    id: int
    title: str
    detail: str
    phase: str
    #: What the agent must be able to show when it is done.  A task without a
    #: check is a task that can never be finished.
    done_when: str
    #: An optional command that proves this task in particular, run through the
    #: build tool.  Without one, the whole boot suite is the check - which proves
    #: the tree still works but says nothing about whether the task was done.
    check: str = ""
    status: str = "pending"
    attempts: int = 0
    last_error: str = ""

    def to_json(self) -> dict:
        return {
            "id": self.id,
            "status": self.status,
            "attempts": self.attempts,
            "last_error": self.last_error,
        }

    def apply(self, data: dict) -> None:
        self.status = data.get("status", self.status)
        self.attempts = data.get("attempts", self.attempts)
        self.last_error = data.get("last_error", self.last_error)


TASK_HEADER = re.compile(r"^### (\d+)\. (.+)$")
FIELD = re.compile(r"^-(?:\s+)(\w[\w ]*):\s*(.*)$")


def parse_plan() -> list[Task]:
    """Read the plan from `AGENT-PLAN.md`.

    The plan is Markdown because a person has to be able to read and edit it, and
    the format is strict enough to parse because the agent has to be able to read
    it too.  Each task is a `### N. title` heading followed by `- key: value`
    lines.
    """
    if not PLAN.is_file():
        raise SystemExit(f"the plan is missing: {PLAN}")
    tasks: list[Task] = []
    current: Task | None = None
    phase = ""

    for line in PLAN.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()

        if stripped.startswith("## "):
            phase = stripped[3:].strip()
            continue

        header = TASK_HEADER.match(stripped)
        if header:
            if current is not None:
                tasks.append(current)
            current = Task(
                id=int(header.group(1)),
                title=header.group(2).strip(),
                detail="",
                phase=phase,
                done_when="",
            )
            continue

        if current is None:
            continue

        field_match = FIELD.match(stripped)
        if field_match:
            key, value = field_match.group(1).strip().lower(), field_match.group(2).strip()
            if key == "done when":
                current.done_when = value
            elif key == "check":
                current.check = value
            elif key == "files":
                current.detail += f"\nFiles: {value}"
            elif key == "why":
                current.detail += f"\nWhy: {value}"
            continue

        # Anything else under a heading is prose belonging to the task.
        if stripped and not stripped.startswith("-"):
            current.detail += (" " if current.detail else "") + stripped

    if current is not None:
        tasks.append(current)
    return tasks


def load_state(tasks: list[Task]) -> None:
    """Apply what previous sessions did."""
    if not STATE.is_file():
        return
    try:
        data = json.loads(STATE.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return
    by_id = {task.id: task for task in tasks}
    for entry in data.get("tasks", []):
        task = by_id.get(entry.get("id"))
        if task is not None:
            task.apply(entry)


def save_state(tasks: list[Task], extra: dict | None = None) -> None:
    """Write progress down.  Cheap, and the only thing that survives a restart."""
    if DRY_RUN:
        # A dry run that changed the state file would be a dry run that had
        # effects, which is the one thing it must not have.
        return
    data = {
        "updated": now(),
        "goal": GOAL,
        "tasks": [task.to_json() for task in tasks],
    }
    if extra:
        data.update(extra)
    try:
        STATE.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    except OSError as exc:
        note(f"cannot write the state file: {exc}", kind="error")


def next_task(tasks: list[Task]) -> Task | None:
    """The next task to do.

    In order, because the plan is ordered by dependency: a task that needs a
    component the earlier tasks build cannot be done first.  A task that has been
    marked blocked is skipped, so one impossible task does not stall the rest.
    """
    for task in tasks:
        if task.status in ("pending", "failed"):
            return task
    return None


# ---------------------------------------------------------------------------
# Talking to the model
# ---------------------------------------------------------------------------


class ModelError(RuntimeError):
    """The model could not be reached or refused to answer."""


def ask(messages: list[dict], *, max_tokens: int = MAX_TOKENS, think: bool = False) -> str:
    """One round trip to the model.

    Deliberately dumb: no retries with backoff, no prompt surgery.  If the model
    is down, the caller finds out and writes it down.  A retry loop here would hide
    the fact that the machine is not keeping up, which is something a person
    needs to know before leaving it for a week.
    """
    payload = {
        "model": MODEL,
        "messages": messages,
        "stream": False,
        "think": think,
        "options": {
            "num_ctx": NUM_CTX,
            "num_predict": max_tokens,
            "temperature": 0.2,
            # A small model benefits from a narrow distribution: the task is to
            # write code that compiles, not to be creative.
            "top_p": 0.9,
        },
    }
    request = urllib.request.Request(
        f"{OLLAMA}/api/chat",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(request, timeout=REQUEST_TIMEOUT) as response:
            body = json.loads(response.read().decode("utf-8"))
    except urllib.error.URLError as exc:
        raise ModelError(f"cannot reach the model at {OLLAMA}: {exc}") from exc
    except (TimeoutError, json.JSONDecodeError) as exc:
        raise ModelError(f"the model did not answer: {exc}") from exc

    message = body.get("message") or {}
    content = message.get("content") or ""
    if not content.strip():
        raise ModelError("the model returned nothing")
    return content


# ---------------------------------------------------------------------------
# The tree
# ---------------------------------------------------------------------------


def tree_summary() -> str:
    """A short map of the repository, for the model's orientation.

    Not a file listing: a small model given two hundred paths will pick the wrong
    one.  This is the shape of the project - what lives where, in one line each.
    """
    lines = []
    for path in sorted(ROOT.iterdir()):
        if path.name.startswith(".") or path.name in {"build", "target", "__pycache__"}:
            continue
        if path.is_dir():
            lines.append(f"{path.name}/")
        else:
            lines.append(path.name)
    return "\n".join(lines)


def read_file(relative: str) -> str | None:
    """Read a file, refusing anything too large to be useful."""
    path = ROOT / relative
    try:
        path.resolve().relative_to(ROOT.resolve())
    except (ValueError, OSError):
        return None
    if not path.is_file():
        return None
    if path.stat().st_size > MAX_FILE_BYTES:
        return None
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return None


def write_file(relative: str, content: str) -> bool:
    """Write a file, refusing to touch the protected ones.

    The old contents are kept in `BACKUPS` so that a change can be undone.  That
    is not a nicety: the first real run of this agent replaced a fifteen hundred
    line build script with a five line note about it, because the model answered
    in the wrong language and nothing checked.  A model that can delete working
    code faster than it can write new code is not an agent, it is a hazard - so
    every write is reversible and every failed build reverts.
    """
    if relative in PROTECTED:
        note(f"refusing to modify {relative}: it is protected", kind="error")
        return False
    path = ROOT / relative
    try:
        path.resolve().relative_to(ROOT.resolve())
    except (ValueError, OSError):
        return False

    # Keep what was there.
    previous = None
    if path.is_file():
        try:
            previous = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            previous = None
    BACKUPS[relative] = previous

    # A write that shrinks a long file to almost nothing is a deletion, whatever
    # it is called.  Refuse it: a real change that shortens a file that much is
    # rare enough to be worth a person looking at.
    if previous is not None and len(previous) > 2000 and len(content) < len(previous) // 5:
        note(
            f"refusing to replace {relative}: {len(previous)} bytes down to {len(content)}",
            kind="warn",
        )
        BACKUPS.pop(relative, None)
        return False

    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        return True
    except OSError as exc:
        note(f"cannot write {relative}: {exc}", kind="error")
        return False


def revert_file(relative: str) -> None:
    """Put a file back the way it was before the last write."""
    if relative not in BACKUPS:
        return
    previous = BACKUPS.pop(relative)
    path = ROOT / relative
    try:
        if previous is None:
            # The file did not exist; the write created it, so remove it.
            if path.is_file():
                path.unlink()
        else:
            path.write_text(previous, encoding="utf-8")
        note(f"reverted {relative}")
    except OSError as exc:
        note(f"cannot revert {relative}: {exc}", kind="error")


def find_files(needle: str, limit: int = 40) -> list[str]:
    """Files whose path contains `needle`, so the agent can find its way."""
    needle = needle.lower().replace("\\", "/")
    found = []
    for path in ROOT.rglob("*"):
        if not path.is_file():
            continue
        relative = path.relative_to(ROOT).as_posix()
        if relative.startswith(("build/", "target/", ".git/", "__pycache__/")):
            continue
        if needle in relative.lower():
            found.append(relative)
            if len(found) >= limit:
                break
    return found


# ---------------------------------------------------------------------------
# Building and booting
# ---------------------------------------------------------------------------


@dataclass
class RunResult:
    """What a command did."""

    ok: bool
    output: str
    code: int


def run_build(args: list[str], *, timeout: int = BUILD_TIMEOUT) -> RunResult:
    """Run `kosmos_build.py` and report what it said.

    Deliberately *not* a copy of the container invocation.  The build tool already
    knows how to enter the image - which paths to mount, which user to run as,
    which environment the toolchain needs - and duplicating that here would mean
    two places to keep in step.  The first version of this function did duplicate
    it, forgot one environment variable, and every build failed in zero seconds
    with "docker is not installed" from inside the container.
    """
    script = ROOT / "kosmos_build.py"
    if not script.is_file():
        return RunResult(False, f"there is no build tool at {script}", 127)

    command = [sys.executable, str(script), *args]
    started = time.time()
    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=timeout,
            cwd=str(ROOT),
        )
    except subprocess.TimeoutExpired:
        return RunResult(False, f"the build did not finish within {timeout} seconds", 124)
    except OSError as exc:
        return RunResult(False, f"cannot run the build tool: {exc}", 127)

    output = (result.stdout or "") + (result.stderr or "")
    note(f"`kosmos_build.py {' '.join(args)}` took {int(time.time() - started)}s, code {result.returncode}")
    return RunResult(result.returncode == 0, output, result.returncode)


def verify(task: Task) -> RunResult:
    """The check that decides whether a task was done.

    A task may name its own command; without one the whole boot suite runs.  The
    difference matters: a model that says "done" without touching anything gets
    the benefit of the doubt from a suite that was already passing, so a task with
    its own check cannot be claimed into existence.
    """
    if task.check:
        return run_build(task.check.split())
    return build_and_test()


def build_and_test() -> RunResult:
    """The check that decides whether a change was real.

    Building alone is not enough: a program that compiles and does not run is the
    normal failure in an operating system.  This builds the images and runs the
    boot tests, which boot the machine on both firmware paths and check what it
    printed.
    """
    return run_build(["test", "all"])


# ---------------------------------------------------------------------------
# The prompts
# ---------------------------------------------------------------------------

SYSTEM = """You are working on KOSMOS, an operating system written from scratch in Rust.

The rules of the project, which you must follow:

1. No stubs.  Never write a function that returns a fake success, a TODO, or a
   hardcoded value that pretends to work.  If something cannot be implemented
   because another part does not exist yet, say so and implement that other part
   instead.
2. Rust only.  No C.  Assembly is allowed where it is genuinely needed: boot,
   context switches, interrupt entry.
3. Everything is split into crates.  Shared code goes in `lib/`.  Code that
   differs per architecture goes in `kernel/amd64/` and exposes the same
   signatures the portable code expects.
4. Comments explain why, not what.  A comment that repeats the code is noise.
5. Small, complete changes.  A change that compiles and boots is worth more than
   three that are almost right.

You answer with a single action, in exactly this format and nothing else:

FILE: path/to/file
```
<the complete new contents of the file>
```

or, when you need to see something first:

READ: path/to/file.rs

or, when the task is done and you can prove it:

DONE: <one sentence saying what you did and how you checked it>

Never write anything outside that format.  Never invent a file path: use READ to
find out what exists."""


def task_prompt(task: Task, tasks: list[Task], observations: list[str]) -> str:
    """The prompt for one step of one task.

    Kept short on purpose.  The model is told what the task is, what "done" means,
    what it has already tried, and what the machine said.  It is not told the whole
    plan, because a small model given the whole plan tries to do the whole plan.
    """
    done = [t for t in tasks if t.status == "done"]
    context = "\n".join(f"  {t.id}. {t.title}" for t in done[-8:]) or "  (nothing yet)"

    parts = [
        f"## The project",
        tree_summary(),
        "",
        f"## What is already done",
        context,
        "",
        f"## Your task, number {task.id}: {task.title}",
        task.detail.strip(),
        "",
        f"Done when: {task.done_when}",
        "",
        f"## Attempt {task.attempts + 1} of {MAX_ATTEMPTS}",
    ]
    if task.last_error:
        parts += ["", "The last attempt failed with:", task.last_error[:2000]]
    if observations:
        parts += ["", "## What you have seen so far"] + observations[-6:]

    parts += [
        "",
        "## Notes from earlier",
        recent_notes(12),
        "",
        "Answer with one action in the format you were given.",
    ]
    return "\n".join(parts)


# ---------------------------------------------------------------------------
# Parsing what the model said
# ---------------------------------------------------------------------------

ACTION = re.compile(r"^(READ|FILE|DONE):\s*(.*)$", re.MULTILINE)
FENCE = re.compile(r"```[a-zA-Z0-9_+-]*\n(.*?)```", re.DOTALL)


@dataclass
class Action:
    """What the model asked to do."""

    kind: str
    target: str
    body: str = ""


def parse_actions(answer: str) -> list[Action]:
    """Every action in one answer, in the order they appear.

    A model asked for one action often gives several - three reads before a
    write - and taking only the first throws away work it has already done.
    Reads are cheap and safe, so they are all honoured; a file write is not, so
    only the first one is taken and the rest are left for the next step, where
    they can be checked against what the build said.
    """
    actions: list[Action] = []
    for match in ACTION.finditer(answer):
        kind = match.group(1)
        target = match.group(2).strip().strip("`'\" ")

        if kind == "DONE":
            actions.append(Action("DONE", target or answer[:200]))
            continue
        if kind == "READ":
            if target:
                actions.append(Action("READ", target))
            continue

        # A FILE action owns everything after its header, so there can only be
        # one per answer.
        tail = answer[match.end():]
        fence = FENCE.search(tail)
        if fence and target:
            actions.append(Action("FILE", target, fence.group(1)))
            break
    return actions


def parse_action(answer: str) -> Action | None:
    """Read the model's answer.

    Forgiving about the shape and strict about the content: models wrap answers in
    explanations, and rejecting the whole answer because of a preamble would waste
    the call.  What is not forgiven is an answer with no action at all - that is
    the model not following the format, and the caller retries with a sharper
    prompt.
    """
    match = ACTION.search(answer)
    if not match:
        return None

    kind = match.group(1)
    target = match.group(2).strip()

    if kind == "DONE":
        return Action("DONE", target or answer[:200])

    if kind == "READ":
        # Strip quotes and trailing punctuation a model likes to add.
        target = target.strip("`'\" ")
        return Action("READ", target)

    # FILE: the body is the first fenced block after the header.
    tail = answer[match.end():]
    fence = FENCE.search(tail)
    if not fence:
        return None
    target = target.strip("`'\" ")
    return Action("FILE", target, fence.group(1))


# ---------------------------------------------------------------------------
# Doing one task
# ---------------------------------------------------------------------------


def do_task(task: Task, tasks: list[Task], *, dry_run: bool = False) -> bool:
    """Attempt one task.  Returns whether it was finished.

    The shape of an attempt: show the model the task, let it look at files, let it
    write files, then build and test.  If the build fails, the error goes back to
    the model as the next attempt's starting point.  Three attempts, then the task
    is marked blocked and the agent moves on.
    """
    task.status = "working"
    BACKUPS.clear()
    READ.clear()
    save_state(tasks)
    note(f"starting task {task.id}: {task.title}")

    observations: list[str] = []
    messages = [
        {"role": "system", "content": SYSTEM},
        {"role": "user", "content": task_prompt(task, tasks, observations)},
    ]

    wrote_anything = False
    steps = 0
    while steps < MAX_STEPS:
        steps += 1
        try:
            answer = ask(messages)
        except ModelError as exc:
            note(f"task {task.id}: {exc}", kind="error")
            task.status = "failed"
            task.last_error = str(exc)
            task.attempts += 1
            save_state(tasks)
            return False

        actions = parse_actions(answer)
        if not actions:
            observations.append("You did not answer in the required format.")
            messages.append({"role": "assistant", "content": answer[:400]})
            messages.append({
                "role": "user",
                "content": "That was not in the format. Answer with FILE:, READ: or DONE: and nothing else.",
            })
            continue

        # Reads first: they cost nothing and they make the next write better.
        read_something = False
        for action in actions:
            if action.kind != "READ":
                continue
            content = read_file(action.target)
            read_something = True
            if content is None:
                observations.append(f"`{action.target}` does not exist.")
                messages.append({"role": "user", "content": f"There is no file `{action.target}`."})
            else:
                READ.add(action.target)
                observations.append(f"Read `{action.target}` ({len(content)} bytes).")
                messages.append({"role": "user", "content": f"Contents of `{action.target}`:\n```\n{content[:6000]}\n```"})

        if read_something:
            messages.append({"role": "assistant", "content": answer[:400]})
            messages.append({
                "role": "user",
                "content": "Now write the file, or say DONE if the task is already complete.",
            })
            continue

        action = actions[0]

        if action.kind == "DONE":
            # A claim of completion is not completion.  Build and test it.
            note(f"task {task.id}: the model says it is done, checking")
            if dry_run:
                note(f"task {task.id}: dry run, not building")
                task.status = "done"
                save_state(tasks)
                return True

            result = verify(task)
            if result.ok:
                if not wrote_anything:
                    # Nothing changed, and the check passed.  Either the task was
                    # already done or the model is claiming work it did not do.
                    # Both are worth saying out loud rather than hiding.
                    note(f"task {task.id} was already satisfied; no change was needed")
                note(f"task {task.id} done: {action.target[:160]}")
                task.status = "done"
                task.attempts += 1
                save_state(tasks)
                return True

            # The machine disagreed.  That is the most useful thing that can
            # happen: it is a concrete error to work from.
            task.attempts += 1
            error = result.output[-LOG_TAIL:]
            task.last_error = error
            observations.append("The check failed.")
            messages.append({"role": "assistant", "content": answer[:400]})
            messages.append({
                "role": "user",
                "content": (
                    "That did not work. The machine said:\n\n"
                    f"```\n{error}\n```\n\n"
                    "Fix it. Answer with FILE: and the complete corrected file."
                ),
            })
            note(f"task {task.id}: the check failed, attempt {task.attempts}", kind="warn")
            if task.attempts >= MAX_ATTEMPTS:
                break
            continue

        # A file write.
        exists = (ROOT / action.target).is_file()
        if exists and action.target not in READ:
            observations.append(f"`{action.target}` exists and has not been read.")
            messages.append({"role": "assistant", "content": answer[:400]})
            messages.append({
                "role": "user",
                "content": (
                    f"`{action.target}` already exists and you have not read it.  "
                    "Reading it first is not optional: a FILE action replaces the "
                    f"whole file, so writing it without reading it deletes everything "
                    f"you did not reproduce.  Answer with READ: {action.target}"
                ),
            })
            continue

        if action.target in PROTECTED:
            observations.append(f"`{action.target}` is protected.")
            messages.append({"role": "assistant", "content": answer[:400]})
            messages.append({"role": "user", "content": "That file is protected. Choose another."})
            continue

        if dry_run:
            note(f"task {task.id}: dry run, would write {action.target} ({len(action.body)} bytes)")
            observations.append(f"Would write `{action.target}`.")
            messages.append({"role": "assistant", "content": answer[:400]})
            messages.append({"role": "user", "content": "Written. Continue, or say DONE."})
            continue

        if not write_file(action.target, action.body):
            observations.append(f"Could not write `{action.target}`.")
            messages.append({"role": "assistant", "content": answer[:400]})
            messages.append({"role": "user", "content": "That file could not be written. Try another."})
            continue

        wrote_anything = True
        note(f"task {task.id}: wrote {action.target} ({len(action.body)} bytes)")
        observations.append(f"Wrote `{action.target}`.")

        # Build after every write: a change that does not compile is worth
        # knowing about before another one is layered on top of it.
        result = build_and_test()
        messages.append({"role": "assistant", "content": answer[:400]})
        if result.ok:
            messages.append({
                "role": "user",
                "content": "That compiled and the tests pass. Continue, or say DONE if the task is complete.",
            })
        else:
            error = result.output[-LOG_TAIL:]
            task.last_error = error
            # Put the file back.  A change that broke the build is not a change
            # to build on: leaving it in place means the next attempt starts from
            # a tree that is worse than the one before it, and a model that keeps
            # trying will keep making it worse.
            revert_file(action.target)
            READ.discard(action.target)
            observations.append("The build failed after that; the change was reverted.")
            messages.append({
                "role": "user",
                "content": (
                    "That did not compile, so the change was undone. The machine said:\n\n"
                    f"```\n{error}\n```\n\n"
                    "Think about what went wrong before writing again. Answer with "
                    "READ: to look at the file, or FILE: with a complete corrected file."
                ),
            })
            task.attempts += 1
            if task.attempts >= MAX_ATTEMPTS:
                break

    # Out of attempts.
    task.status = "blocked"
    save_state(tasks)
    note(
        f"task {task.id} is blocked after {steps} steps and {task.attempts} failed builds; "
        f"moving on. Last error: {task.last_error[:200] or '(none)'}",
        kind="warn",
    )
    return False


# ---------------------------------------------------------------------------
# The goal check
# ---------------------------------------------------------------------------


def goal_reached() -> bool:
    """Whether Supermium runs and loads a page.

    The check is a real boot with a real screenshot, not a claim.  It looks for the
    program in the tree and for the test that exercises it, and runs that test.
    """
    if not (ROOT / "KOSMOS" / "userspace" / "supermium").is_dir() and not (
        ROOT / "userspace" / "supermium"
    ).is_dir():
        return False
    result = run_build(["test", "supermium"])
    return result.ok


# ---------------------------------------------------------------------------
# The loop
# ---------------------------------------------------------------------------


def run(args: argparse.Namespace) -> int:
    tasks = parse_plan()
    load_state(tasks)

    if args.status:
        done = sum(1 for task in tasks if task.status == "done")
        print(f"plan: {len(tasks)} tasks, {done} done")
        for task in tasks:
            mark = {"done": "x", "blocked": "!", "failed": "?", "working": ">"}.get(task.status, " ")
            print(f"  [{mark}] {task.id:3d}. {task.title}")
        if (ROOT / "AGENT-STATE.json").is_file():
            data = json.loads((ROOT / "AGENT-STATE.json").read_text(encoding="utf-8"))
            print(f"\nlast updated: {data.get('updated', '?')}")
        return 0

    note(f"agent starting: {len(tasks)} tasks, model {MODEL}")

    if args.task is not None:
        target = next((task for task in tasks if task.id == args.task), None)
        if target is None:
            print(f"there is no task {args.task}", file=sys.stderr)
            return 2
        ok = do_task(target, tasks, dry_run=args.dry_run)
        return 0 if ok else 1

    # The main loop.  It does not stop on a failed task: the plan is ordered by
    # dependency, but a task that turns out to be impossible should not stop the
    # ones after it.  It stops when there is nothing left, or when the goal is
    # reached, or when it is told to.
    while True:
        task = next_task(tasks)
        if task is None:
            if goal_reached():
                note(f"the goal is reached: {GOAL}")
                return 0
            note("the plan is finished but the goal is not reached; stopping", kind="warn")
            return 1

        do_task(task, tasks, dry_run=args.dry_run)

        if args.once:
            return 0

        if goal_reached():
            note(f"the goal is reached: {GOAL}")
            return 0

        # A pause between tasks, so a machine left alone for a week is not
        # hammered, and so the log is readable.
        time.sleep(args.pause)


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        description="Port ReactOS's behaviour to KOSMOS, one task at a time.",
        epilog=(
            "The plan is AGENT-PLAN.md, progress is AGENT-STATE.json, and the "
            "notes are AGENT-logs.md.  Edit the plan to change what the agent does."
        ),
    )
    parser.add_argument("--once", action="store_true", help="do one task and stop")
    parser.add_argument("--status", action="store_true", help="show progress and exit")
    parser.add_argument("--task", type=int, metavar="N", help="do task N and stop")
    parser.add_argument("--dry-run", action="store_true", help="say what would happen, change nothing")
    parser.add_argument(
        "--pause",
        type=int,
        default=5,
        metavar="SECONDS",
        help="wait between tasks (default: 5)",
    )
    args = parser.parse_args(argv)

    global DRY_RUN
    DRY_RUN = args.dry_run

    try:
        return run(args)
    except KeyboardInterrupt:
        note("stopped by hand")
        return 130
    except SystemExit:
        raise
    except Exception:  # noqa: BLE001 - a crash must be written down, not printed
        note(f"the agent crashed:\n```\n{traceback.format_exc()[-2000:]}\n```", kind="error")
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
