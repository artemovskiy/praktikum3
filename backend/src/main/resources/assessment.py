import json
import sys
from pathlib import Path

import clips


def evaluate(engine, event):
    engine.reset()
    for fact in list(engine.facts()):
        if fact.template.name in {"traffic-event", "network-node", "policy"}:
            fact.retract()
    symbol = clips.Symbol
    engine.find_template("network-node").assert_fact(
        id=event["nodeId"], role=symbol(event["nodeRole"]),
        criticality=symbol(event["criticality"]))
    engine.find_template("policy").assert_fact(
        service=symbol(event["policyService"]), value=symbol(event["policyValue"]))
    engine.find_template("traffic-event").assert_fact(
        src=event["srcIp"], dst=event["nodeId"], protocol=symbol(event["protocol"]),
        port=event["port"], rate=symbol(event["rate"]), payload=event["payloadSig"],
        **{"failed-logins": event["failedLogins"]})
    engine.run()
    threats, verdicts, recommendations = [], [], []
    stage = None
    for fact in engine.facts():
        name = fact.template.name
        if name == "threat-indicator":
            threats.append(f"{fact['type']} ({fact['severity']})")
        elif name == "security-verdict":
            verdicts.append(f"{fact['target']}: {fact['action']} ({fact['reason']})")
        elif name == "candidate-action":
            recommendations.append(f"{fact['service']}: {fact['action']} ({fact['reason']})")
        elif name == "analysis-stage":
            stage = fact["n"]
    score_fact, = engine.find_template("assessment-score").facts()
    return dict(threats=threats, verdict="; ".join(verdicts) or
                f"На этапе {stage} правила не вывели вердикт",
                recommendation="; ".join(recommendations) or "Рекомендации не выведены",
                score=score_fact["value"], grade=str(score_fact["grade"]), event=event)


engine = clips.Environment()
engine.load(sys.argv[1])
event = json.load(sys.stdin)
result = evaluate(engine, event) if event is not None else {"rules": len(list(engine.rules()))}
Path(sys.argv[2]).write_text(json.dumps(result), encoding="utf-8")