"""Properties and failure injection for exact coverage-based review planning."""
from itertools import combinations
import random

import pytest
from pydantic import ValidationError

from skylee.sovereign.verification_planner import (
    Action, PlanningInput, Target, choose, topological_order,
)


def act(key, covers, cost=1, parents=None, mandatory=False):
    return dict(key=key, kind="measurement", covers=covers, cost=cost,
                parents=parents or [], mandatory=mandatory)


def plan(actions, budget=10):
    return PlanningInput(actions=actions, budget=budget)


def test_dependency_order_and_cycle():
    assert topological_order({"c":{"b"}, "a":set(), "b":{"a"}}) == ["a","b","c"]
    with pytest.raises(ValueError, match="Cyclic"):
        topological_order({"a":{"b"}, "b":{"a"}})
    with pytest.raises(ValueError, match="Unknown"):
        topological_order({"a":{"not_present"}})


def test_mandatory_ancestor_cost_and_required_cover():
    p = plan([act("a",["low"],2), act("b",["high"],4,["a"],True)],5)
    report = choose(p, {"low","high"}, [Target("high",10,True)])
    assert report["status"] == "mandatory_budget_exceeded"
    assert report["mandatory_closure"] == ["a","b"]
    assert report["mandatory_cost"] == 6
    assert report["required_uncovered"] == ["high"]
    assert not report["checks_executed"]
    assert not report["production_authority"]


def test_required_uncovered_is_not_feasible():
    p = plan([act("one",["a"],2)],2)
    result = choose(p, {"a","b"}, [Target("a",5,True),Target("b",9,True)])
    assert result["selected"] == ["one"]
    assert result["status"] == "required_uncovered"
    assert result["required_uncovered"] == ["b"]
    assert not result["feasible"]


def test_union_coverage_prevents_duplicate_value():
    p = plan([act("a",["x"],2),act("b",["x"],2),act("c",["y"],2)],4)
    targets = [Target("x",10,False),Target("y",5,False)]
    result = choose(p, {"x","y"}, targets)
    assert result["selected"] == ["a","c"]
    assert result["covered_priority"] == 15
    assert result["remaining_budget"] == 0


def test_non_greedy_optimum():
    p = plan([act("wide",["a","b"],5),act("a",["a"],3),
              act("c",["c"],3)],6)
    targets = [Target("a",9,False),Target("b",1,False),Target("c",8,False)]
    result = choose(p, {"a","b","c"}, targets)
    assert result["selected"] == ["a","c"]
    assert result["covered_priority"] == 17


def test_required_beats_higher_optional_priority():
    p = plan([act("a",["a"],3),act("b",["b"],3)],3)
    result = choose(p, {"a","b"}, [Target("a",1,True),Target("b",999,False)])
    assert result["selected"] == ["a"]
    assert result["feasible"]


@pytest.mark.parametrize("actions", [
    [act("a",["x"],parents=["a"])],
    [act("a",["x","x"])],
    [act("a",["x"]),act("a",["x"])],
    [act("a",["x"],cost=True)],
    [act("a",["x"],cost=0)],
    [act("a",["x"],parents=["b","b"])],
])
def test_schema_rejects_bad_actions(actions):
    with pytest.raises(ValidationError):
        plan(actions)


def test_unknown_cover_and_parent():
    with pytest.raises(ValueError,match="unknown claim"):
        choose(plan([act("a",["unknown"])]), {"a"}, [])
    with pytest.raises(ValueError,match="Unknown"):
        choose(plan([act("a",["a"],parents=["b"])]), {"a"}, [])


def test_no_actions_is_explicitly_feasible_only_without_required_targets():
    p=plan([],0)
    assert choose(p,{"a"},[])["feasible"]
    assert not choose(p,{"a"},[Target("a",1,True)])["feasible"]


@pytest.mark.parametrize("seed",range(20))
def test_exact_against_exhaustive_independent_reference(seed):
    rng = random.Random(seed)
    keys = ["k"+str(i) for i in range(4)]
    targets = [Target(k,rng.randint(1,20),rng.random()<0.4) for k in keys]
    actions=[]
    for i in range(6):
        names=["a"+str(j) for j in range(i)]
        actions.append(act("a"+str(i),rng.sample(keys,rng.randint(1,3)),
                           rng.randint(1,6),rng.sample(names,min(len(names),rng.randint(0,2))),
                           rng.random()<0.1))
    budget=rng.randint(0,20)
    report=choose(plan(actions,budget),set(keys),targets)
    best=None
    for count in range(len(actions)+1):
        for subset in combinations(actions,count):
            chosen={a["key"] for a in subset}
            if any(a["mandatory"] and a["key"] not in chosen for a in actions):
                continue
            if any(set(a["parents"])-chosen for a in subset):
                continue
            cost=sum(a["cost"] for a in subset)
            if cost>budget:
                continue
            covered={k for a in subset for k in a["covers"]}
            rank=(sum(t.required and t.key not in covered for t in targets),
                  -sum(t.priority for t in targets if t.key in covered),
                  cost,len(chosen),tuple(sorted(chosen)))
            if best is None or rank<best:
                best=rank
    if best is None:
        assert report["status"]=="mandatory_budget_exceeded"
    else:
        assert report["selected_cost"]==best[2]
        assert tuple(sorted(report["selected"]))==best[4]
        assert report["covered_priority"]==-best[1]
        assert report["feasible"]==(best[0]==0)
