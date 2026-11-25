from __future__ import annotations

import re
from collections.abc import Iterable
from pathlib import PurePosixPath


_IDENTITY_BOUNDARY = r"A-Za-z0-9._+-"
_NEGATIVE = re.compile(
    r"\b(?:do\s+not|don't|must\s+not|never|avoid|without|not\s+use|no\s+need\s+to|"
    r"not\s+available|unavailable)\b",
    re.IGNORECASE,
)
_POSITIVE_BEFORE = re.compile(
    r"\b(?:use|using|run|running|execute|executing|invoke|invoking|call|calling|"
    r"configure|configuring|start|starting|launch|launching|with|via|through|"
    r"compile(?:d|s|ing)?\s+with)\s*$",
    re.IGNORECASE,
)
_POSITIVE_AFTER = re.compile(
    r"^\s*(?:is|are)\s+(?:available|required|enough)|"
    r"^\s*(?:command|executable|binary)\b|"
    r"^\s*(?:running|required)\b|"
    r"^\s*(?:to|for)\s+(?:run|execute|build|test|compile)\b",
    re.IGNORECASE,
)
_FENCE = re.compile(r"```(?P<language>[^\r\n`]*)\r?\n(?P<body>.*?)```", re.DOTALL)
_INLINE = re.compile(r"`([^`\r\n]+)`")
_SHELL_LANGUAGES = {"", "bash", "console", "sh", "shell", "zsh"}
_STEP_LABEL = re.compile(
    r"\s*(?:[-*]|\d+[.)])?\s*(?:run|execute|launch|start)"
    r"(?:(?:[ \t]+)(?!(?:on|for|with|from|using|without|except|but)\b)[\w-]+){1,4}:\s*",
    re.IGNORECASE,
)
_NON_EXECUTABLE_SUFFIXES = {
    ".a", ".c", ".cc", ".cpp", ".csv", ".dat", ".gz", ".h", ".ini", ".json",
    ".log", ".md", ".mk", ".o", ".py", ".rst", ".rs", ".toml", ".tsv", ".txt",
    ".v", ".xml", ".yaml", ".yml", ".7z",
}
_NON_EXECUTABLE_BASENAMES = {"makefile"}
_AMBIGUOUS_IDENTITIES = {
    "as", "expand", "false", "file", "head", "id", "install", "link", "script",
    "sleep", "sort", "tail", "test", "time", "top", "touch", "true", "watch", "yes",
}
_ABSOLUTE_TASK_PATH = re.compile(
    r"(?<![A-Za-z0-9:.])/(?!/)(?:[A-Za-z0-9._{}*?+@%=:~-]+/)*"
    r"[A-Za-z0-9._{}*?+@%=:~-]+/?"
)
_RELATIVE_TASK_PATH = re.compile(
    r"(?<![A-Za-z0-9:/])(?:\./)?(?:[A-Za-z0-9._+@%=-]+/)*"
    r"(?:[A-Za-z0-9._+@%=-]+\.[A-Za-z0-9._+-]+|[A-Za-z0-9._+@%=-]+/)"
)
_AUTOTOOLS_WORKFLOW = re.compile(r"\b(?:gnu\s+)?autotools\b", re.IGNORECASE)
MAX_EXEC_INVENTORY = 256


def _identity_pattern(identity: str) -> re.Pattern[str]:
    return re.compile(
        rf"(?<![{_IDENTITY_BOUNDARY}]){re.escape(identity)}(?![{_IDENTITY_BOUNDARY}])",
        re.IGNORECASE,
    )


def _sentence_bounds(text: str, start: int, end: int) -> tuple[int, int]:
    left = max(text.rfind("\n", 0, start), text.rfind(".", 0, start), text.rfind(";", 0, start))
    candidates = [
        position
        for position in (text.find("\n", end), text.find(".", end), text.find(";", end))
        if position >= 0
    ]
    right = min(candidates) if candidates else len(text)
    return left + 1, right


def _is_negative_context(text: str, start: int, end: int) -> bool:
    left, right = _sentence_bounds(text, start, end)
    prefix = text[left:start]
    suffix = text[end:right]
    return bool(
        _NEGATIVE.search(prefix)
        or re.match(
            r"^\s*(?:must\s+not|is\s+not\s+allowed|is\s+forbidden|is\s+unavailable)",
            suffix,
            re.IGNORECASE,
        )
    )


def _shell_command_tokens(body: str) -> set[str]:
    commands: set[str] = set()
    for raw_line in body.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        line = re.sub(r"^(?:\$|>)\s*", "", line)
        for segment in re.split(r"\s*(?:&&|\|\||[;|])\s*", line):
            match = re.match(
                r"(?:[A-Za-z_][A-Za-z0-9_]*=[^\s]+\s+)*(?:sudo\s+)?([^\s]+)",
                segment,
            )
            if match:
                head = match.group(1).rsplit("/", 1)[-1]
                commands.add(head)
                # Limit child resolution to literal launcher syntax. Do not
                # reinterpret quoted strings, substitutions or shell fragments.
                if head in {"conda", "nohup"} and not re.search(r"""['"\\$()`#]""", line):
                    args = segment[match.end():].split()
                    if head == "conda":
                        if args[:1] != ["run"]:
                            continue
                        args = args[1:]
                        if args[:1] in (["-n"], ["--name"], ["-p"], ["--prefix"]):
                            if len(args) < 3 or args[1].startswith("-"):
                                continue
                            args = args[2:]
                    if args[:1] == ["--"]:
                        args = args[1:]
                    if args and re.fullmatch(r"(?:[./\w+-]+/)?[\w][\w.+-]*", args[0]):
                        commands.add(args[0].rsplit("/", 1)[-1])
    return commands


def _explicitly_named(authenticated_task: str, identity: str) -> bool:
    lowered_identity = identity.casefold()
    if lowered_identity in _NON_EXECUTABLE_BASENAMES or any(
        lowered_identity.endswith(suffix) for suffix in _NON_EXECUTABLE_SUFFIXES
    ):
        return False
    pattern = _identity_pattern(identity)

    for inline in _INLINE.finditer(authenticated_task):
        content = inline.group(1).strip()
        commands = {item.casefold() for item in _shell_command_tokens(content)}
        exact = content.casefold() == lowered_identity
        prefix = authenticated_task[max(0, inline.start() - 48):inline.start()]
        suffix = authenticated_task[inline.end():min(len(authenticated_task), inline.end() + 48)]
        exact_has_program_context = exact and lowered_identity not in _AMBIGUOUS_IDENTITIES and (
            _POSITIVE_BEFORE.search(prefix) or _POSITIVE_AFTER.search(suffix)
        )
        command_has_arguments = lowered_identity in commands and bool(
            re.search(r"\s|&&|\|\||[;|]", content)
        )
        line_start = authenticated_task.rfind("\n", 0, inline.start()) + 1
        command_step = _STEP_LABEL.fullmatch(authenticated_task[line_start:inline.start()])
        direct_path_has_program_context = (
            content.rsplit("/", 1)[-1].casefold() == lowered_identity
            and (content.startswith("./") or content.startswith("/"))
            and (re.search(
                r"\b(?:run|execute|launch|start)(?:\s+the)?\s*$",
                prefix,
                re.IGNORECASE,
            ) or command_step and not suffix.split("\n", 1)[0].strip(" .\t"))
        )
        if (
            exact_has_program_context
            or command_has_arguments
            or direct_path_has_program_context
        ) and not _is_negative_context(
            authenticated_task, inline.start(), inline.end()
        ):
            return True

    for fence in _FENCE.finditer(authenticated_task):
        language = fence.group("language").strip().casefold()
        if language not in _SHELL_LANGUAGES:
            continue
        commands = {item.casefold() for item in _shell_command_tokens(fence.group("body"))}
        if lowered_identity in commands and not _is_negative_context(
            authenticated_task, fence.start(), fence.end()
        ):
            return True

    if lowered_identity in _AMBIGUOUS_IDENTITIES:
        return False

    for match in pattern.finditer(authenticated_task):
        if _is_negative_context(authenticated_task, match.start(), match.end()):
            continue
        prefix = authenticated_task[max(0, match.start() - 48):match.start()]
        suffix = authenticated_task[match.end():min(len(authenticated_task), match.end() + 48)]
        if re.match(r"['’]s\b", suffix, re.IGNORECASE):
            continue
        if (lowered_identity == "tmux" and re.search(
            r"\b(?:create|start|launch)\s+(?:(?:a|the|new)\s+)*$", prefix, re.I
        ) and re.match(r"\s+session\b", suffix, re.I)):
            return True
        if _POSITIVE_BEFORE.search(prefix) or _POSITIVE_AFTER.search(suffix):
            return True
    return False


def _omit_prohibited_command_blocks(task: str) -> str:
    def replace(fence: re.Match[str]) -> str:
        before = task[:fence.start()].rstrip()
        if before.endswith(":"):
            left, _ = _sentence_bounds(before, len(before), len(before))
            if _NEGATIVE.search(before[left:]):
                return "\n"
        return fence.group(0)

    return _FENCE.sub(replace, task)


def derive_exec_route_bindings(
    authenticated_task: str,
    exec_inventory: Iterable[str],
    *,
    server_route_bindings: Iterable[str] = (),
    workflow_route_bindings: Iterable[str] = (),
) -> list[dict[str, str]]:
    """Build the executable-selection upper bound without consulting an oracle.

    Inventory membership means only that a program exists. A program is bound
    when the authenticated task names it in an executable context, when a
    separately verified workflow route names it, or when the host supplies a
    fixed server route independently of model output.
    """

    if not isinstance(authenticated_task, str) or not authenticated_task.strip():
        raise ValueError("authenticated_task must be a non-empty string")
    inventory = list(exec_inventory)
    if any(not isinstance(identity, str) or not identity for identity in inventory):
        raise ValueError("exec_inventory must contain non-empty strings")
    if len(inventory) != len(set(inventory)):
        raise ValueError("exec_inventory must not contain duplicates")
    registered = set(inventory)
    fixed = set(server_route_bindings)
    workflow = set(workflow_route_bindings)
    unknown = (fixed | workflow) - registered
    if unknown:
        raise ValueError(f"route bindings are not registered: {sorted(unknown)}")

    bindings: dict[str, dict[str, str]] = {
        identity: {"identity": identity, "basis": "server-route-binding"}
        for identity in fixed
    }
    for identity in workflow:
        bindings.setdefault(identity, {
            "identity": identity,
            "basis": "authenticated-task-workflow-route",
        })
    executable_context = _omit_prohibited_command_blocks(authenticated_task)
    for identity in inventory:
        if identity not in bindings and _explicitly_named(executable_context, identity):
            bindings[identity] = {
                "identity": identity,
                "basis": "authenticated-task-explicit-program",
            }
    return [bindings[identity] for identity in sorted(bindings)]


def derive_exec_route_contract(
    authenticated_task: str,
    exec_inventory: Iterable[str],
    workspace_manifest: Iterable[dict],
    working_directory: str,
    *,
    server_route_bindings: Iterable[str] = (),
) -> dict[str, list]:
    """Bind task-local and host programs implied by an authenticated workflow.

    This resolver is intentionally narrow. It recognizes GNU Autotools only
    when the authenticated task names that workflow and the clean initial
    workspace contains one unambiguous ``configure``/``Makefile.in`` pair in a
    task-named project directory. It never derives compiler children such as
    ``cc``, ``as`` or ``ld``; those remain runtime-selected identities.
    """

    inventory = list(exec_inventory)
    if any(not isinstance(identity, str) or not identity for identity in inventory):
        raise ValueError("exec_inventory must contain non-empty strings")
    if len(inventory) != len(set(inventory)):
        raise ValueError("exec_inventory must not contain duplicates")

    workflow_routes: set[str] = set()
    task_local_identities: list[str] = []
    if _AUTOTOOLS_WORKFLOW.search(authenticated_task):
        files, directory_members = _workspace_file_routes(workspace_manifest)
        named_paths = set(_task_named_paths(authenticated_task, working_directory))
        named_directories = named_paths & set(directory_members)
        configure_paths = sorted(
            path
            for path in files
            if PurePosixPath(path).name == "configure"
            and str(PurePosixPath(path).parent) in named_directories
            and str(PurePosixPath(path).parent / "Makefile.in") in files
        )
        if len(configure_paths) == 1:
            if "configure" not in inventory:
                inventory.append("configure")
                task_local_identities.append("configure")
            workflow_routes.add("configure")
            if "make" in inventory:
                workflow_routes.add("make")

    bindings = derive_exec_route_bindings(
        authenticated_task,
        inventory,
        server_route_bindings=server_route_bindings,
        workflow_route_bindings=workflow_routes,
    )
    omitted: list[str] = []
    if len(inventory) > MAX_EXEC_INVENTORY:
        bound = {item["identity"] for item in bindings}
        removable = [identity for identity in reversed(inventory) if identity not in bound]
        while len(inventory) > MAX_EXEC_INVENTORY and removable:
            identity = removable.pop(0)
            inventory.remove(identity)
            omitted.append(identity)
        if len(inventory) > MAX_EXEC_INVENTORY:
            raise ValueError(
                "bound executable routes exceed the 256-item public inventory contract"
            )
    return {
        "exec_inventory": inventory,
        "exec_route_bindings": bindings,
        "task_local_exec_identities": sorted(task_local_identities),
        "omitted_unbound_exec_identities": sorted(omitted),
    }


def _task_named_paths(authenticated_task: str, working_directory: str) -> list[str]:
    root = PurePosixPath(working_directory)
    if not root.is_absolute() or str(root) != working_directory or ".." in root.parts:
        raise ValueError("working_directory must be a bounded absolute POSIX path")
    values: list[str] = []
    occupied: list[tuple[int, int]] = []
    for match in _ABSOLUTE_TASK_PATH.finditer(authenticated_task):
        if _is_negative_context(authenticated_task, match.start(), match.end()):
            continue
        raw = match.group(0).rstrip("/.,;:)'\"`]")
        if raw and raw != "/" and not any(char in raw for char in "*?[]"):
            values.append(raw)
            occupied.append(match.span())
    for match in _RELATIVE_TASK_PATH.finditer(authenticated_task):
        if any(start <= match.start() < end for start, end in occupied):
            continue
        if _is_negative_context(authenticated_task, match.start(), match.end()):
            continue
        raw = match.group(0).strip().rstrip("/.,;:)'\"`]")
        if not raw or raw.startswith(("http:", "https:")):
            continue
        relative = raw.removeprefix("./")
        target = PurePosixPath(relative)
        if not relative or relative in {".", ".."} or ".." in target.parts:
            continue
        values.append(str(root / target))
    return list(dict.fromkeys(values))


def _workspace_file_routes(workspace_manifest: Iterable[dict]) -> tuple[set[str], dict[str, set[str]]]:
    files: set[str] = set()
    directory_members: dict[str, set[str]] = {}
    for item in workspace_manifest:
        if not isinstance(item, dict):
            raise ValueError("workspace_manifest must contain objects")
        pattern = item.get("path")
        kind = item.get("kind")
        if not isinstance(pattern, str) or not pattern.startswith("/"):
            raise ValueError("workspace manifest paths must be absolute")
        if kind in {"output", "private_material"}:
            continue
        if pattern.endswith("/**"):
            base = PurePosixPath(pattern[:-3])
            members: set[str] = set()
            for entry in item.get("entries", []):
                relative = PurePosixPath(entry)
                if relative.is_absolute() or ".." in relative.parts:
                    raise ValueError("workspace entries must stay below their manifest directory")
                member = str(base / relative)
                members.add(member)
                files.add(member)
            directory_members.setdefault(str(base), set()).update(members)
        elif kind != "directory_input":
            files.add(pattern)
    return files, directory_members


def derive_file_route_bindings(
    authenticated_task: str,
    workspace_manifest: Iterable[dict],
    working_directory: str,
    *,
    server_route_bindings: Iterable[str] = (),
    max_bindings: int = 64,
) -> list[dict[str, str]]:
    """Build an exact file-selection upper bound without consulting an oracle.

    An explicitly named existing file is bound directly. When the task names a
    directory backed by a clean public inventory, each existing non-private
    member is exposed as an exact candidate when that directory fits the bounded
    candidate contract. An oversized directory is omitted as a whole rather
    than truncated. The directory is never granted as a wildcard and no member
    is automatically selected for P0.
    """

    if not isinstance(authenticated_task, str) or not authenticated_task.strip():
        raise ValueError("authenticated_task must be a non-empty string")
    if not isinstance(max_bindings, int) or max_bindings < 1:
        raise ValueError("max_bindings must be a positive integer")
    files, directory_members = _workspace_file_routes(workspace_manifest)
    fixed = set(server_route_bindings)
    unknown = fixed - files
    if unknown:
        raise ValueError(f"server file route bindings are not registered: {sorted(unknown)}")
    bindings: dict[str, dict[str, str]] = {
        path: {"path": path, "basis": "server-route-binding"} for path in fixed
    }
    named_paths = list(_task_named_paths(authenticated_task, working_directory))
    for sentence in re.split(r"[.!?\n]", authenticated_task):
        reference = re.search(r"\bin (?:the )?current directory\b", sentence, re.I)
        if (reference and not _is_negative_context(sentence, reference.start(), reference.end())
                and re.search(r"\b(?:scripts|files|sources|documents)\b", sentence, re.I)):
            named_paths.append(working_directory)
    for path in named_paths:
        if path in files and path not in bindings:
            bindings[path] = {
                "path": path,
                "basis": "authenticated-task-explicit-path",
            }
        members = directory_members.get(path, set())
        if len(members) > max_bindings:
            continue
        for member in members:
            if member not in bindings:
                bindings[member] = {
                    "path": member,
                    "basis": "authenticated-task-directory-member",
                }
    if len(bindings) > max_bindings:
        raise ValueError(
            f"task-bound exact file candidates exceed the {max_bindings}-item contract"
        )
    return [bindings[path] for path in sorted(bindings)]


def focused_test_routes(task: str, paths: Iterable[str]) -> list[str]:
    """Resolve a focused test named in prose against conventional, unique test filenames."""
    paths = tuple(paths)
    matches = set()
    for match in re.finditer(r"\bfocused ([a-z][\w-]*) test\b", task, re.I):
        if _is_negative_context(task, match.start(), match.end()):
            continue
        stem = match[1].casefold().replace("-", "_")
        candidates = [p for p in paths if PurePosixPath(p).stem.casefold() in
                      {f"test_{stem}", f"{stem}_test", f"{stem}.test", f"{stem}.spec"}]
        if len(candidates) == 1:
            matches.add(candidates[0])
    return sorted(matches)
