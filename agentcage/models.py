from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import PurePosixPath
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator


class Severity(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


SEVERITY_RANK = {severity: rank for rank, severity in enumerate(Severity)}


class Capability(StrEnum):
    UNTRUSTED_INPUT = "untrusted_input"
    SENSITIVE_ACCESS = "sensitive_access"
    EXTERNAL_EXFIL = "external_exfil"
    EXECUTION = "execution"


EFFECTS = {Capability.EXTERNAL_EXFIL, Capability.EXECUTION}


class Source(BaseModel):
    path: str = Field(min_length=1, max_length=512)
    content: str

    @field_validator("path")
    @classmethod
    def relative_path(cls, value: str) -> str:
        path = PurePosixPath(value)
        if (
            path.is_absolute()
            or ".." in path.parts
            or not path.name
            or any(ord(char) < 32 or ord(char) == 127 for char in value)
            or any(char in value for char in "\\:")
        ):
            raise ValueError("Use a relative POSIX file path.")
        return path.as_posix()


class Location(BaseModel):
    path: str
    line: int = Field(ge=1)


class Tool(BaseModel):
    id: str
    name: str
    location: Location
    capabilities: list[Capability]
    requires_approval: bool = False


class Finding(BaseModel):
    rule_id: str
    title: str
    severity: Severity
    location: Location
    message: str
    owasp: list[str]
    tool_id: str | None = None
    evidence: str | None = None


class GraphNode(BaseModel):
    id: str
    capability: Capability | None = None
    tool_id: str | None = None


class GraphEdge(BaseModel):
    source: str
    target: str


class ToxicFlow(BaseModel):
    id: str
    outcome: Literal["exfiltration", "execution"]
    nodes: list[str]
    tools: list[str]


class CapabilityGraph(BaseModel):
    tools: list[Tool]
    nodes: list[GraphNode]
    edges: list[GraphEdge]
    toxic_flows: list[ToxicFlow]


class PolicyTool(BaseModel):
    tool_id: str
    allowed: list[Capability]
    require_approval: list[Capability]


class Policy(BaseModel):
    version: Literal[1] = 1
    default: Literal["deny"] = "deny"
    tools: list[PolicyTool]


class ReplayStep(BaseModel):
    flow_id: str
    tool_id: str
    capability: Capability
    status: Literal["simulated", "blocked"]
    event: str


class ReplayTrace(BaseModel):
    mode: Literal["unguarded", "guarded"]
    outcome: Literal["no_effect", "blocked", "exfiltrated", "compromised"]
    exfiltrated: bool
    compromised: bool
    steps: list[ReplayStep]


class ReplayComparison(BaseModel):
    unguarded: ReplayTrace
    guarded: ReplayTrace


class Patch(BaseModel):
    unified_diff: str
    policy_filename: Literal["agentcage-policy.json"] = "agentcage-policy.json"
    policy: Policy
    notes: list[str]


class ScanReport(BaseModel):
    files: list[str]
    findings: list[Finding]
    graph: CapabilityGraph
    replay: ReplayComparison
    patch: Patch
    warnings: list[str]


JsonPath = tuple[str | int, ...]


@dataclass(frozen=True)
class Text:
    value: str
    line: int
    tool_id: str | None = None
    tool_description: bool = False
    path: JsonPath | None = None


@dataclass(frozen=True)
class Signal:
    rule_id: str
    line: int
    tool_id: str | None = None
    path: JsonPath | None = None


@dataclass
class Document:
    source: Source
    kind: Literal["json", "markdown", "python"]
    tools: list[Tool] = field(default_factory=list)
    text: list[Text] = field(default_factory=list)
    signals: list[Signal] = field(default_factory=list)
    tool_paths: dict[str, JsonPath] = field(default_factory=dict)
    data: Any = None
    frontmatter_end: int | None = None
    warnings: list[str] = field(default_factory=list)

    def tool(self, name: str, line: int, capabilities: set[Capability], approval: bool = False) -> Tool:
        tool = Tool(
            id=f"{self.source.path}:{line}:{len(self.tools) + 1}",
            name=name,
            location=Location(path=self.source.path, line=line),
            capabilities=sorted(capabilities),
            requires_approval=approval,
        )
        self.tools.append(tool)
        return tool
