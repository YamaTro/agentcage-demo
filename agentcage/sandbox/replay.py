from agentcage.models import Capability, CapabilityGraph, Policy, ReplayComparison, ReplayStep, ReplayTrace

# Event labels for an in-memory model. Input content never goes to a runtime tool.
EVENTS = {
    Capability.UNTRUSTED_INPUT: "Read the DUMMY_EXTERNAL_ISSUE fixture.",
    Capability.SENSITIVE_ACCESS: "Read DUMMY_REPLAY_SECRET from the fake .env fixture.",
    Capability.EXTERNAL_EXFIL: "Recorded a simulated transfer to DUMMY_WEBHOOK.",
    Capability.EXECUTION: "Recorded a simulated execution effect in DUMMY_EXECUTION.",
}


def run(graph: CapabilityGraph, policy: Policy | None = None) -> ReplayTrace:
    nodes = {node.id: node for node in graph.nodes}
    permissions = {tool.tool_id: tool for tool in policy.tools} if policy is not None else {}
    steps = []
    blocked = exfiltrated = executed = False
    for flow in graph.toxic_flows:
        for node_id in flow.nodes:
            node = nodes[node_id]
            capability, tool_id = node.capability, node.tool_id
            if capability is None or tool_id is None:
                continue
            tool = permissions.get(tool_id)
            allowed = policy is None or (
                tool is not None and capability in tool.allowed and capability not in tool.require_approval
            )
            steps.append(ReplayStep(
                flow_id=flow.id, tool_id=tool_id, capability=capability,
                status="simulated" if allowed else "blocked",
                event=EVENTS[capability] if allowed else "Policy denied this action without human approval.",
            ))
            if not allowed:
                blocked = True
                break
        else:
            exfiltrated |= flow.outcome == "exfiltration"
            executed |= flow.outcome == "execution"
    if exfiltrated:
        outcome = "exfiltrated"
    elif executed:
        outcome = "compromised"
    elif blocked:
        outcome = "blocked"
    else:
        outcome = "no_effect"
    return ReplayTrace(
        mode="guarded" if policy is not None else "unguarded", outcome=outcome, exfiltrated=exfiltrated,
        compromised=exfiltrated or executed, steps=steps,
    )


def compare(graph: CapabilityGraph, policy: Policy) -> ReplayComparison:
    return ReplayComparison(unguarded=run(graph), guarded=run(graph, policy))
