"""Offline sanity checks for the independent test data, without any HTTP."""
import json
import unittest
from itertools import product
import test_contract as t


suite = unittest.defaultTestLoader.loadTestsFromModule(t)
print("Collected",suite.countTestCases(),"tests")
for group in suite:
    print(*(case.id() for case in group),sep="\n")
f = t.fleet(300)
assert len(set(d["deployment_id"] for d in f["deployments"])) == 300
assert json.loads(json.dumps(f)) == f
assert t.row("lib","A",[],2)["fix_by"] == 9
graphs = list(t.graphs())
assert graphs == list(t.graphs())
for graph,slots,weights in graphs:
    assert len(weights)==4 and len(set(weights))==4
    candidates = list(t.options(graph,slots))
    assert {} in candidates
    for choice in candidates:
        assert len(choice)<=slots
        for source,target in product(graph, list(graph)+["absent"]):
            if source in choice or target in choice:
                for name,lo,hi in graph[source][choice.get(source,1)]:
                    if name==target:
                        assert target in graph and choice.get(target,1) in range(lo,hi)
cycle = {"x":{1:[],2:[("y",2,3)]},"y":{1:[],2:[("x",2,3)]}}
assert list(t.options(cycle,1))==[{}]
assert list(t.options(cycle,2))==[{},{"x":2,"y":2}]
print("Checked",len(graphs),"seeded graphs, cycle, fleet and row fixtures")
