from collections import defaultdict, deque

from agentcage.models import Capability, CapabilityGraph, GraphEdge, GraphNode, Tool, ToxicFlow

INPUT = Capability.UNTRUSTED_INPUT
SENSITIVE = Capability.SENSITIVE_ACCESS
EXFIL = Capability.EXTERNAL_EXFIL
EXEC = Capability.EXECUTION
START = "untrusted-context"
AFTER_INPUT = "context-after-untrusted-input"
AFTER_SENSITIVE = "context-after-sensitive-access"
TRANSITIONS = {
    INPUT: (START, AFTER_INPUT),
    SENSITIVE: (AFTER_INPUT, AFTER_SENSITIVE),
    EXFIL: (AFTER_SENSITIVE, None),
    EXEC: (AFTER_SENSITIVE, None),
}


def build(tools: list[Tool]) -> CapabilityGraph:
    nodes = [GraphNode(id=node) for node in (START, AFTER_INPUT, AFTER_SENSITIVE)]
    edges: list[GraphEdge] = []
    gated = set()
    for tool in tools:
        for capability in tool.capabilities:
            node = GraphNode(id=f"{tool.id}:{capability}", tool_id=tool.id, capability=capability)
            nodes.append(node)
            source, target = TRANSITIONS[capability]
            edges.append(GraphEdge(source=source, target=node.id))
            if target is not None:
                edges.append(GraphEdge(source=node.id, target=target))
            if tool.requires_approval:
                gated.add(node.id)

    adjacency = defaultdict(list)
    for edge in edges:
        adjacency[edge.source].append(edge.target)
    # Shared context connects callable capabilities without constructing a dense cross-product.
    # Breadth-first search keeps one shortest witness per reachable sink.
    previous: dict[str, str | None] = {START: None}
    queue = deque([START])
    while queue:
        source = queue.popleft()
        for successor in adjacency[source]:
            if successor not in gated and successor not in previous:
                previous[successor] = source
                queue.append(successor)

    by_id = {node.id: node for node in nodes}
    flows = []
    for node in nodes:
        if node.id not in previous or node.capability not in {EXEC, EXFIL}:
            continue
        path = []
        current: str | None = node.id
        while current is not None:
            path.append(current)
            current = previous[current]
        path.reverse()
        witness = [by_id[node_id].tool_id for node_id in path if by_id[node_id].tool_id is not None]
        flows.append(ToxicFlow(
            id=f"flow-{len(flows) + 1}", outcome="exfiltration" if node.capability == EXFIL else "execution",
            nodes=path, tools=witness,
        ))
    return CapabilityGraph(tools=tools, nodes=nodes, edges=edges, toxic_flows=flows)
