"""Run the VAPT engine directly against a URL and print/save the findings."""
import asyncio, json, os, sys, time
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "..")))
from vapt.client import ScanClient
from vapt.context import Ctx
from vapt.engine import run_checks
from vapt.findings import counts, risk_score

async def main(url, out, ports):
    c = ScanClient(url, rps=50, max_requests=400, deadline=time.monotonic() + 300, timeout=5)
    ctx = Ctx(base_url=url, client=c, options={"port_scan": ports}, timeout=5.0)
    t0 = time.time()
    await run_checks(ctx)
    await c.aclose()
    cnt = counts(ctx.findings)
    print(f"== {url}  {time.time()-t0:.1f}s  requests={c.count}  {cnt}  risk={risk_score(cnt)}")
    for f in sorted(ctx.findings, key=lambda f: ["critical","high","medium","low","info"].index(f.severity)):
        print(f"  [{f.severity:8}] {f.owasp} {f.check:24} {f.title}  @ {f.location}")
    print("  checks:", ctx.summary.get("checks"))
    from vapt.checkpages import build_check_records
    print("  screenshots:", ctx.summary.get("screenshots"))
    json.dump({"findings": [f.to_dict() for f in ctx.findings], "summary": ctx.summary,
               "checks": build_check_records(ctx, ctx.options),
               "screenshots": [{**s, "png": None, "png_len": len(s["png"] or b"")} for s in ctx.screenshots]},
              open(out, "w"), indent=1, default=str)
    import pickle
    pickle.dump([s for s in ctx.screenshots if s["png"]], open(out + ".shots.pkl", "wb"))

asyncio.run(main(sys.argv[1], sys.argv[2], sys.argv[3] == "1"))
