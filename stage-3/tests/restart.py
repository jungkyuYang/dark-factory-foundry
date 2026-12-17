"""Run seed once, restart the disposable service on its disk, then run verify."""
import argparse
import httpx

from contract import Service, adv, pkg, same


def probe(t, seed):
    ice = {"deployment_id":"D0","from":1,"until":2,"day":0}
    yank = dict(pkg("heron","2.0"),day=0)
    plan = dict(day=1,slots=5)
    if seed:
        t.reset()
        for v in ["1","2","3"]:
            t.release(pkg("heron",v))
        t.install(0,[pkg("heron","1.0")])
        t.publish(adv(e="heron",hi="2"))
        t.call("/freezes",ice,"team0",201,key="ice")
        t.call("/yanks",yank,"feed",key="ban")
        same(t.call("/plans",plan,"ops",201,key="first"),{"plan":dict(plan,upgrades=[])})
        return
    same(t.call("/summary"),dict(day=1,risk=90,overdue=0,open_exposures=1,exploited_open=0))
    same(t.rows(),[dict(pkg("heron","1.0"),deployment_id="D0",advisory_id="A",opened_day=0,
                        fix_by=7,overdue=False,exploited=False)])
    same(t.call("/freezes",ice,"team0",201,key="ice"),{"freeze":ice})
    same(t.call("/yanks",yank,"feed",key="ban"),{"yank":dict(yank,version="2")})
    same(t.call("/plans",plan,"ops",201,key="first"),{"plan":dict(plan,upgrades=[])})
    t.call("/yanks",dict(yank,day=1),"feed",409,"already_yanked",key="verify-yank")
    same(t.plan(2,5),[])
    rows = t.plan(3,5)
    same(len(rows),1)
    same(rows[0],dict(pkg("heron",rows[0]["version"]),deployment_id="D0"))
    t.assertRegex(rows[0]["version"],r"^(?:0!)?3(?:\.0){0,4}\Z")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("phase",choices=["seed","verify"])
    phase = parser.parse_args().phase
    test = Service()
    with httpx.Client(trust_env=False) as test.client:
        probe(test,phase=="seed")
    print(phase,"passed")
