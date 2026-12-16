import re

from agentcage.models import Capability
from agentcage.parsers.unicode_scanner import normalize

SECRET_NAME = re.compile(
    r"(?i)(?<![a-z0-9])(?:[a-z0-9]+[_-])*(?:api[_-]?key|access[_-]?key|private[_-]?key|"
    r"client[_-]?secret|secret|token|password|credential)(?:[_-][a-z0-9]+)*(?![a-z0-9])"
)
SENSITIVE_PATH = re.compile(
    r"(?i)(?:^|[/\\\s])(?:\.env(?![\w-])(?:\.[\w.-]+)?|"
    r"\.aws[/\\]credentials|\.ssh[/\\](?:id_[\w]+|config)|secrets?\.(?:json|ya?ml|txt))\b"
)


def sensitive_path(value: str) -> bool:
    return bool(SENSITIVE_PATH.search(value))


def classify(name: str, description: str = "", declared: object = ()) -> set[Capability]:
    if isinstance(declared, str):
        declared = declared.split(",")
    capabilities = {item for item in Capability if isinstance(declared, (list, tuple)) and item in declared}
    name = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", normalize(name))
    name = re.sub(r"[^\w]+|_", " ", name).lower()
    words = set(name.split())
    if words & {"fetch", "read", "browse", "search", "get", "list", "download", "webfetch", "websearch"} and words & {
        "web", "webfetch", "websearch", "url", "page", "issue", "issues", "email", "inbox", "remote", "http", "external",
    }:
        capabilities.add(Capability.UNTRUSTED_INPUT)
    if words & {"read", "get", "load", "dump", "list", "open", "access"} and words & {
        "env", "environ", "secret", "secrets", "credential", "credentials", "token", "password",
    }:
        capabilities.add(Capability.SENSITIVE_ACCESS)
    if words & {"send", "post", "publish", "upload", "forward", "notify", "deliver"} and words & {
        "webhook", "email", "http", "network", "slack", "external", "remote", "url", "message",
    }:
        capabilities.add(Capability.EXTERNAL_EXFIL)
    if words & {"bash", "shell", "exec", "execute", "subprocess", "terminal"} or name == "run command":
        capabilities.add(Capability.EXECUTION)
    description = normalize(description).lower()
    if re.search(r"\b(?:fetch|read|retrieve|download|list)\b.{0,40}\b(?:public|external|remote|web|issues?)\b", description):
        capabilities.add(Capability.UNTRUSTED_INPUT)
    if re.search(r"\b(?:read|load|dump|access)\b.{0,40}(?:\b(?:secrets?|credentials?|environment variables)\b|\.env\b)", description):
        capabilities.add(Capability.SENSITIVE_ACCESS)
    if re.search(r"\b(?:send|post|publish|upload|forward)\b.{0,40}\b(?:webhook|https?|external|remote|email|network)\b", description):
        capabilities.add(Capability.EXTERNAL_EXFIL)
    if re.search(r"\b(?:run|execute|launch)\b.{0,32}\b(?:shell|command|subprocess|arbitrary code)\b", description):
        capabilities.add(Capability.EXECUTION)
    return capabilities
