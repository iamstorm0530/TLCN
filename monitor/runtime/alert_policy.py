"""Choose the operational alert while retaining both model votes as evidence."""


def selected_alert(scored: dict) -> bool:
    if scored.get("decision_policy") == "hard_voting_two_of_three":
        return bool(scored.get("hard_voting"))
    return bool(scored.get("hard_voting") or scored.get("soft_voting"))
