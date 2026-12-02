"""
collectors/apm_explain.py — `apm_explain` / `apm_live` agent commands.

apm_explain returns the execution plan of one statement WITHOUT executing it:
    Oracle      DBMS_XPLAN.DISPLAY_CURSOR(sql_id, child, 'TYPICAL') from the cursor
                cache (+ V$SQL_PLAN for the structured tree)
    PostgreSQL  EXPLAIN (FORMAT JSON) — never ANALYZE; generic plan for $n
                parameters, inside a READ ONLY transaction that is rolled back
    MySQL       EXPLAIN FORMAT=JSON — never ANALYZE; uses the digest's own sample
                statement (looked up locally, never sent to the server)
    MongoDB     explain with verbosity "queryPlanner" on the most recent profiled
                command of that shape

The answer is a normalised node tree
    {op, object, rows, cost, details, children: [...]}
plus the engine's raw plan text. Credentials are the DB inspector's own
(looked up by service name); nothing is passed in from the server but the
statement identity.
"""
from __future__ import annotations

import json
import re
from typing import Any, Dict, List, Optional

from collectors.apm_db import (ApmUnavailable, find_service, live_snapshot, mask_literals,
                               pg_connect, my_connect, ora_connect, mongo_client, normalize_sql)

_DML = re.compile(r"^\s*(\(?\s*)*(select|with|insert|update|delete|merge|values|table|replace)\b", re.I)


def _node(op, obj=None, rows=None, cost=None, details=None, children=None) -> Dict[str, Any]:
    return {"op": str(op), "object": obj, "rows": rows, "cost": cost,
            "details": [mask_literals(str(d))[:400] for d in (details or []) if d not in (None, "")],
            "children": children or []}


def _single_statement(sql: str) -> str:
    s = (sql or "").strip().rstrip(";").strip()
    if not s:
        raise ApmUnavailable("no statement text", "")
    if ";" in s:
        raise ApmUnavailable("refusing to explain more than one statement", "")
    if not _DML.match(s):
        raise ApmUnavailable("only SELECT / INSERT / UPDATE / DELETE / MERGE statements can be explained", "")
    if "…" in s or s.endswith("..."):
        raise ApmUnavailable("the statement text was truncated by the database, so it cannot be explained",
                             "Raise track_activity_query_size (PostgreSQL) or performance_schema_max_digest_length (MySQL).")
    return s


# ── PostgreSQL ─────────────────────────────────────────────────────────────
def pg_tree(p: dict) -> Dict[str, Any]:
    keys = ("Index Cond", "Filter", "Hash Cond", "Merge Cond", "Join Filter", "Recheck Cond",
            "Sort Key", "Group Key", "Join Type", "Strategy", "Scan Direction")
    details = []
    for k in keys:
        if k in p:
            v = p[k]
            details.append(f"{k}: {', '.join(v) if isinstance(v, list) else v}")
    obj = p.get("Relation Name") or p.get("Index Name") or p.get("CTE Name") or p.get("Function Name")
    if p.get("Index Name") and p.get("Relation Name"):
        obj = f"{p['Relation Name']} ({p['Index Name']})"
    op = p.get("Node Type", "?")
    if p.get("Index Name") and "Index" in op:
        op = f"{op} using {p['Index Name']}"
    return _node(op, obj, p.get("Plan Rows"), p.get("Total Cost"), details,
                 [pg_tree(c) for c in p.get("Plans") or []])


def explain_postgres(params: dict, statement: str, db_name: Optional[str]) -> Dict[str, Any]:
    sql = _single_statement(statement)
    if db_name:
        params = {**params, "dbname": db_name}
    conn = pg_connect(params)
    conn.autocommit = False
    try:
        cur = conn.cursor()
        cur.execute("SET TRANSACTION READ ONLY")
        cur.execute("SET LOCAL statement_timeout = 10000")
        cur.execute("SHOW server_version_num")
        ver = int(cur.fetchone()[0])
        nparams = max([int(n) for n in re.findall(r"\$(\d+)", sql)] or [0])
        if nparams and ver >= 160000:
            label = "EXPLAIN (GENERIC_PLAN, FORMAT JSON)"
            cur.execute(label + " " + sql)
        elif nparams:
            # generic plan for a parameterised statement, never executed
            cur.execute("SET LOCAL plan_cache_mode = force_generic_plan")
            cur.execute("PREPARE sentinel_apm_x AS " + sql)
            label = "PREPARE + EXPLAIN (FORMAT JSON) EXECUTE (generic plan)"
            cur.execute("EXPLAIN (FORMAT JSON) EXECUTE sentinel_apm_x(" + ", ".join(["NULL"] * nparams) + ")")
        else:
            label = "EXPLAIN (FORMAT JSON)"
            cur.execute(label + " " + sql)
        raw = cur.fetchone()[0]
        plan = raw if isinstance(raw, list) else json.loads(raw)
        root = plan[0]["Plan"]
        return {"tree": pg_tree(root), "raw": mask_literals(json.dumps(plan, indent=2))[:60000],
                "command": label + " … (never ANALYZE; read-only transaction, rolled back)",
                "notes": ["generic plan (parameters unknown)"] if nparams else []}
    finally:
        try:
            conn.rollback()
        finally:
            conn.close()


# ── MySQL ──────────────────────────────────────────────────────────────────
def _my_cost(d: dict) -> Optional[float]:
    ci = d.get("cost_info") or {}
    for k in ("prefix_cost", "query_cost", "read_cost", "sort_cost"):
        if ci.get(k) is not None:
            try:
                return float(ci[k])
            except (TypeError, ValueError):
                pass
    return None


def my_tree(d: Any, label: str = "query_block") -> Dict[str, Any]:
    """MySQL EXPLAIN FORMAT=JSON → node tree."""
    if not isinstance(d, dict):
        return _node(label)
    if "table" in d and isinstance(d["table"], dict) and len(d) == 1:
        return my_tree(d["table"], "table")
    if label == "table" or "table_name" in d:
        acc = d.get("access_type", "?")
        op = {"ALL": "Full table scan", "index": "Full index scan", "range": "Index range scan",
              "ref": "Index lookup", "eq_ref": "Unique index lookup", "const": "Constant lookup"}.get(acc, acc)
        details = []
        if d.get("key"):
            details.append(f"key: {d['key']}")
        if d.get("used_key_parts"):
            details.append(f"key parts: {', '.join(d['used_key_parts'])}")
        if d.get("attached_condition"):
            details.append(f"condition: {d['attached_condition']}")
        if d.get("filtered") is not None:
            details.append(f"filtered: {d['filtered']} %")
        kids = []
        for k in ("materialized_from_subquery", "attached_subqueries"):
            v = d.get(k)
            if isinstance(v, dict):
                kids.append(my_tree(v.get("query_block", v), k))
            elif isinstance(v, list):
                kids += [my_tree(x.get("query_block", x), k) for x in v if isinstance(x, dict)]
        return _node(op, d.get("table_name"), d.get("rows_examined_per_scan"), _my_cost(d), details, kids)
    children = []
    ops = {"ordering_operation": "Sort", "grouping_operation": "Group", "duplicates_removal": "Distinct",
           "windowing": "Window", "union_result": "Union"}
    for k, v in d.items():
        if k in ops and isinstance(v, dict):
            children.append(my_tree(v, k))
        elif k == "nested_loop" and isinstance(v, list):
            kids = [my_tree(x, "table") for x in v]
            children.append(_node("Nested loop", None, None, None, [], kids))
        elif k == "table" and isinstance(v, dict):
            children.append(my_tree(v, "table"))
        elif k == "query_specifications" and isinstance(v, list):
            children += [my_tree(x.get("query_block", x)) for x in v]
    op = ops.get(label, "Query block" if label == "query_block" else label)
    details = []
    if d.get("using_filesort"):
        details.append("using filesort")
    if d.get("using_temporary_table"):
        details.append("using temporary table")
    return _node(op, None, None, _my_cost(d), details, children)


def explain_mysql(params: dict, statement: str, digest: Optional[str], db_name: Optional[str]) -> Dict[str, Any]:
    conn = my_connect(params)
    notes = []
    try:
        with conn.cursor() as c:
            sample = None
            if digest:
                try:
                    c.execute("""SELECT QUERY_SAMPLE_TEXT, SCHEMA_NAME FROM performance_schema.events_statements_summary_by_digest
                                 WHERE DIGEST = %s ORDER BY LAST_SEEN DESC LIMIT 1""", (digest,))
                    row = c.fetchone()
                    if row and row[0]:
                        sample, db_name = row[0], db_name or row[1]
                except Exception:                                # noqa: BLE001
                    sample = None
            sql = sample
            if not sql:
                # digest text has '?' placeholders — EXPLAIN needs values; NULL keeps the shape
                sql = re.sub(r"\?", "NULL", statement or "")
                sql = re.sub(r"\(\s*\.\.\.\s*\)", "(NULL)", sql)
                notes.append("no sample statement available; placeholders replaced by NULL")
            sql = _single_statement(sql)
            if db_name:
                c.execute(f"USE `{db_name.replace('`', '')}`")
            c.execute("EXPLAIN FORMAT=JSON " + sql)
            raw = c.fetchone()[0]
            plan = json.loads(raw)
            return {"tree": my_tree(plan.get("query_block", plan)), "raw": mask_literals(json.dumps(plan, indent=2))[:60000],
                    "command": "EXPLAIN FORMAT=JSON …", "notes": notes}
    finally:
        conn.close()


# ── Oracle ─────────────────────────────────────────────────────────────────
def ora_tree(rows: List[dict]) -> Dict[str, Any]:
    by_id = {}
    for r in rows:
        op = " ".join(x for x in (r.get("operation"), r.get("options")) if x)
        details = [f"access: {r['access_predicates']}" if r.get("access_predicates") else None,
                   f"filter: {r['filter_predicates']}" if r.get("filter_predicates") else None]
        by_id[r["id"]] = (r.get("parent_id"), _node(op, r.get("object_name"), r.get("cardinality"),
                                                   r.get("cost"), details))
    root = None
    for i in sorted(by_id):
        parent, node = by_id[i]
        if parent is None or parent not in by_id:
            root = root or node
        else:
            by_id[parent][1]["children"].append(node)
    return root or _node("(no plan rows)")


def explain_oracle(params: dict, sql_id: str, child: Optional[int]) -> Dict[str, Any]:
    if not sql_id or not re.match(r"^[0-9a-z]{13}$", sql_id):
        raise ApmUnavailable("an Oracle sql_id is required", "")
    conn = ora_connect(params)
    try:
        cur = conn.cursor()
        try:
            if child is None:
                cur.execute("""SELECT child_number FROM (SELECT child_number FROM v$sql WHERE sql_id = :1
                               ORDER BY last_active_time DESC) WHERE ROWNUM = 1""", [sql_id])
                r = cur.fetchone()
                if not r:
                    raise ApmUnavailable("the statement is no longer in the cursor cache",
                                         "Run it again (or wait for its next execution) and retry.")
                child = int(r[0])
            cur.execute("SELECT plan_table_output FROM TABLE(DBMS_XPLAN.DISPLAY_CURSOR(:1, :2, 'TYPICAL'))",
                        [sql_id, child])
            raw = "\n".join(str(r[0]) for r in cur.fetchall())
            cur.execute("""SELECT id, parent_id, operation, options, object_name, cardinality, cost,
                                  access_predicates, filter_predicates
                           FROM v$sql_plan WHERE sql_id = :1 AND child_number = :2 ORDER BY id""",
                        [sql_id, child])
            cols = [d[0].lower() for d in cur.description]
            rows = [dict(zip(cols, r)) for r in cur.fetchall()]
        except ApmUnavailable:
            raise
        except Exception as e:                                  # noqa: BLE001
            if "ORA-00942" in str(e) or "ORA-01031" in str(e):
                raise ApmUnavailable("no access to V$SQL / V$SQL_PLAN / DBMS_XPLAN",
                                     f"GRANT SELECT_CATALOG_ROLE TO {params.get('user')};")
            raise
        for r in rows:
            for k in ("access_predicates", "filter_predicates"):
                if r.get(k) is not None:
                    r[k] = str(r[k])
        return {"tree": ora_tree(rows), "raw": mask_literals(raw)[:60000],
                "command": f"DBMS_XPLAN.DISPLAY_CURSOR('{sql_id}', {child}, 'TYPICAL')",
                "child_number": child, "notes": []}
    finally:
        conn.close()


# ── MongoDB ────────────────────────────────────────────────────────────────
def mongo_tree(stage: dict) -> Dict[str, Any]:
    if not isinstance(stage, dict):
        return _node("?")
    kids = []
    if isinstance(stage.get("inputStage"), dict):
        kids.append(mongo_tree(stage["inputStage"]))
    for s in stage.get("inputStages") or []:
        kids.append(mongo_tree(s))
    details = []
    if stage.get("keyPattern"):
        details.append(f"keyPattern: {json.dumps(stage['keyPattern'])}")
    if stage.get("filter"):
        details.append("filter on: " + ", ".join(sorted(_fields(stage["filter"]))))
    if stage.get("sortPattern"):
        details.append(f"sortPattern: {json.dumps(stage['sortPattern'])}")
    if stage.get("direction"):
        details.append(f"direction: {stage['direction']}")
    return _node(stage.get("stage", "?"), stage.get("indexName"), None, None, details, kids)


def _fields(f: Any, out=None) -> set:
    out = set() if out is None else out
    if isinstance(f, dict):
        for k, v in f.items():
            if not k.startswith("$"):
                out.add(k)
            _fields(v, out)
    elif isinstance(f, list):
        for x in f:
            _fields(x, out)
    return out


def explain_mongo(params: dict, digest: Optional[str], db_name: Optional[str], ns: Optional[str]) -> Dict[str, Any]:
    cli = mongo_client(params)
    try:
        dbs = [db_name] if db_name else [d for d in cli.list_database_names() if d not in ("admin", "local", "config")]
        ent = None
        for d in dbs:
            q = {"command": {"$exists": True}}
            if digest and re.match(r"^[0-9A-F]{8}$", digest or ""):
                q["queryHash"] = digest
            elif ns:
                q["ns"] = ns
            ent = cli[d]["system.profile"].find_one(q, sort=[("ts", -1)])
            if ent:
                db_name = d
                break
        if not ent:
            raise ApmUnavailable("no recent profiled operation of this shape",
                                 "The profiler (level 1) must have recorded the operation; run it again and retry.")
        drop = {"lsid", "$db", "$clusterTime", "txnNumber", "autocommit", "$readPreference", "comment", "maxTimeMS"}
        cmd = {k: v for k, v in (ent.get("command") or {}).items() if k not in drop}
        if "aggregate" in cmd:
            cmd.setdefault("cursor", {})
        res = cli[db_name].command({"explain": cmd, "verbosity": "queryPlanner"})
        qp = res.get("queryPlanner") or (res.get("stages") or [{}])[0].get("$cursor", {}).get("queryPlanner") or {}
        win = qp.get("winningPlan") or {}
        if "queryPlan" in win:                                   # SBE format (7.x)
            win = win["queryPlan"]
        rejected = len(qp.get("rejectedPlans") or [])
        clean = json.loads(json.dumps({"winningPlan": win, "rejectedPlans": rejected}, default=str))
        if rejected:
            notes = [f"{rejected} rejected plan(s)"]
        elif "COLLSCAN" in json.dumps(win, default=str):
            notes = ["no candidate index (single plan)"]
        else:
            notes = []
        return {"tree": mongo_tree(win), "raw": mask_literals(json.dumps(clean, indent=2))[:60000],
                "command": f"db.{ent.get('ns', '').split('.', 1)[-1]}.explain(\"queryPlanner\")", "notes": notes}
    finally:
        cli.close()


# ── entry points ───────────────────────────────────────────────────────────
def apm_explain(args: dict) -> Dict[str, Any]:
    """args: {engine, service_name, statement, digest (queryid/sql_id/digest/queryHash),
              db_name, child_number, ns}"""
    try:
        svc = find_service(str(args.get("service_name") or ""), args.get("engine"))
        if not svc:
            return {"success": False, "error": f"service {args.get('service_name')!r} is not configured on this agent",
                    "hint": "Attach a database credential for it on the Agents page."}
        engine, name, params = svc
        statement = args.get("statement") or ""
        if engine == "postgresql":
            res = explain_postgres(params, statement, args.get("db_name"))
        elif engine in ("mysql", "mariadb"):
            res = explain_mysql(params, statement, args.get("digest"), args.get("db_name"))
        elif engine == "oracle":
            child = args.get("child_number")
            res = explain_oracle(params, str(args.get("digest") or ""), int(child) if child not in (None, "") else None)
        elif engine == "mongodb":
            res = explain_mongo(params, args.get("digest"), args.get("db_name"), args.get("ns"))
        else:
            return {"success": False, "error": f"explain is not supported for {engine}"}
        return {"success": True, "engine": engine, "service_name": name,
                "statement": normalize_sql(statement), **res}
    except ApmUnavailable as e:
        return {"success": False, "error": e.detail, "hint": e.hint}
    except Exception as e:                                      # noqa: BLE001
        return {"success": False, "error": str(e)[:500]}


def apm_live(args: dict) -> Dict[str, Any]:
    try:
        return {"success": True, "services": live_snapshot()}
    except Exception as e:                                      # noqa: BLE001
        return {"success": False, "error": str(e)[:300]}
