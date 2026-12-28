"""Python inspection by reading the syntax tree. The code is never run."""

from __future__ import annotations

import ast

from repoguard.engine.code.patterns import is_encoded_blob, raw_public_ip, sensitive_location
from repoguard.engine.model import CheckResult, ProjectFile
from repoguard.report import make_finding

SHELL_CALLS = {"os.system", "os.popen", "commands.getoutput", "pty.spawn"}
SUBPROCESS = {"subprocess.run", "subprocess.call", "subprocess.check_call",
              "subprocess.check_output", "subprocess.Popen", "subprocess.getoutput",
              "subprocess.getstatusoutput"}
UNSAFE_LOADERS = {"pickle.load", "pickle.loads", "cPickle.load", "cPickle.loads",
                  "dill.load", "dill.loads", "marshal.load", "marshal.loads",
                  "joblib.load", "yaml.unsafe_load", "shelve.open", "cloudpickle.load",
                  "cloudpickle.loads"}
NETWORK_PREFIXES = ("requests.", "urllib.request.", "httpx.", "aiohttp.", "urllib3.", "socket.")


def parse(text: str) -> ast.Module | None:
    try:
        return ast.parse(text)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return None


def import_aliases(tree: ast.AST) -> dict[str, str]:
    aliases: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.asname:
                    aliases[alias.asname] = alias.name
                else:
                    root = alias.name.split(".")[0]
                    aliases[root] = root
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            for alias in node.names:
                aliases[alias.asname or alias.name] = f"{node.module}.{alias.name}"
    return aliases


def call_name(node: ast.Call, aliases: dict[str, str]) -> str:
    parts: list[str] = []
    func = node.func
    while isinstance(func, ast.Attribute):
        parts.append(func.attr)
        func = func.value
    if not isinstance(func, ast.Name):
        return ""
    parts.append(aliases.get(func.id, func.id))
    return ".".join(reversed(parts))


def keyword(node: ast.Call, name: str) -> ast.expr | None:
    return next((kw.value for kw in node.keywords if kw.arg == name), None)


def constant(node: ast.expr | None):
    return node.value if isinstance(node, ast.Constant) else None


def is_execution(node: ast.Call, name: str) -> bool:
    return name in {"eval", "exec", "builtins.eval", "builtins.exec"} | SHELL_CALLS | SUBPROCESS


def is_network(name: str) -> bool:
    return name.startswith(NETWORK_PREFIXES)


def inspect_python(file: ProjectFile, result: CheckResult, tree: ast.Module) -> None:
    aliases = import_aliases(tree)

    def add(rule: str, node: ast.AST, detail: str) -> None:
        result.findings.append(make_finding(rule, file, getattr(node, "lineno", None), detail))

    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            value = node.value
            if location := sensitive_location(value):
                add("code.sensitive_file_access", node, location)
            if ip := raw_public_ip(value):
                add("code.raw_ip_connection", node, ip)
            if is_encoded_blob(value):
                add("code.obfuscation", node, "Long encoded text value")
            continue
        if not isinstance(node, ast.Call):
            continue
        name = call_name(node, aliases)
        first = node.args[0] if node.args else None
        if name in {"eval", "exec", "builtins.eval", "builtins.exec"}:
            add("code.dynamic_execution", node, f"{name}()")
        elif name in SHELL_CALLS:
            add("code.shell_command", node, f"{name}()")
        elif name in SUBPROCESS:
            shell = constant(keyword(node, "shell")) is True
            literal = isinstance(first, ast.Constant) or (
                isinstance(first, (ast.List, ast.Tuple)) and all(isinstance(e, ast.Constant) for e in first.elts))
            if shell or not literal:
                add("code.shell_command", node, f"{name}()" + (" with shell=True" if shell else ""))
        elif name in UNSAFE_LOADERS:
            add("code.unsafe_deserialization", node, f"{name}()")
        elif name == "yaml.load":
            loader = keyword(node, "Loader") or (node.args[1] if len(node.args) > 1 else None)
            loader_name = getattr(loader, "attr", getattr(loader, "id", ""))
            if "Safe" not in loader_name:
                add("code.unsafe_deserialization", node, "yaml.load() without a safe loader")
        elif name == "torch.load" and constant(keyword(node, "weights_only")) is False:
            add("code.unsafe_deserialization", node, "torch.load(weights_only=False)")
        elif name in {"__import__", "importlib.import_module"} and first is not None and constant(first) is None:
            add("code.dynamic_import", node, f"{name}()")
        elif name in {"os.setuid", "os.seteuid"} and constant(first) == 0:
            add("code.elevated_privileges", node, f"{name}(0)")
        if constant(keyword(node, "trust_remote_code")) is True:
            add("code.custom_model_code", node, "trust_remote_code=True")
        if name in SHELL_CALLS | SUBPROCESS and first is not None:
            words = [n.value for n in ast.walk(first) if isinstance(n, ast.Constant) and isinstance(n.value, str)]
            if any(w.strip().split(" ")[0] in {"sudo", "doas", "pkexec"} for w in words):
                add("code.elevated_privileges", node, "sudo command")

    for scope in scopes(tree):
        _download_and_run(scope, aliases, add)


def scopes(tree: ast.Module):
    yield tree
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            yield node


def _own_nodes(scope: ast.AST):
    stack = list(ast.iter_child_nodes(scope))
    while stack:
        node = stack.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            continue
        yield node
        stack.extend(ast.iter_child_nodes(node))


def flows_into_execution(scope: ast.AST, aliases: dict[str, str], source) -> list[ast.Call]:
    """Find execution calls whose argument comes from `source` within one scope."""
    nodes = list(_own_nodes(scope))
    tainted: set[str] = set()

    def derived(expr: ast.AST) -> bool:
        for n in ast.walk(expr):
            if isinstance(n, ast.Call) and source(call_name(n, aliases)):
                return True
            if isinstance(n, ast.Name) and n.id in tainted:
                return True
        return False

    assignments = sorted((n for n in nodes if isinstance(n, (ast.Assign, ast.AnnAssign, ast.With))),
                         key=lambda n: n.lineno)
    for node in assignments:
        pairs = []
        if isinstance(node, ast.Assign):
            pairs = [(t, node.value) for t in node.targets]
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            pairs = [(node.target, node.value)]
        elif isinstance(node, ast.With):
            pairs = [(i.optional_vars, i.context_expr) for i in node.items if i.optional_vars]
        for target, value in pairs:
            if derived(value):
                tainted.update(n.id for n in ast.walk(target) if isinstance(n, ast.Name))

    hits = []
    for node in nodes:
        if isinstance(node, ast.Call) and is_execution(node, call_name(node, aliases)):
            if any(derived(arg) for arg in node.args):
                hits.append(node)
    return hits


def _download_and_run(scope: ast.AST, aliases: dict[str, str], add) -> None:
    for call in flows_into_execution(scope, aliases, is_network):
        add("code.remote_code_execution_chain", call, "Downloaded content is passed to an execution function")
