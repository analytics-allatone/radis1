from sqlalchemy.future import select
from fastapi import APIRouter , Depends , HTTPException , status , Query, Header, Request
from core.settings import settings
from utils.audit import audit
from api.v1.agent_enroll_api import mint_enrollment

from sqlalchemy.ext.asyncio import AsyncSession
from pathlib import Path
import base64
import os
from typing import Optional , List
from sqlalchemy import desc ,select, func

###############################################
#                                             #
#              LOCAL MODULES IMPORT           #
#                                             #
###############################################
from db.db import  get_async_db
from schemas.v1.standard_schema import standard_success_response
from schemas.v1.agent_management_schema import (
    GetAgentsResponse , AgentData, AgentStatusCount,
    AgentGroupCount , AgentOSCount, IsValidAgentNameResponse,
    ExistingGroup , ExistingGroupsResponse , AgentInstallationCommandResponse,
    AvailableEnginesResponse , AvailableEngines
)

from models.agent_model import Agents , AgentGroups , ServicesCredentials

from auth.jwt_auth import verify_token , verify_admin_token
from utils.mqtt_utils import mqtt_request
from models.credential_model import CredentialStorage,WebInspectConfig
from schemas.v1.agent_management_schema import (
        AddCredentialRequest, AddCredentialResponse,
        GetCredentialsResponse, CredentialData,AddWebConfigRequest,
        UpdateWebConfigRequest,WebConfigData,AddWebConfigResponse,
        GetWebConfigsResponse,FlyStartRequest,AppServerStartRequest)
from utils.web_config import (canon_server, clean, load_tls_hosts,
                                  dump_tls_hosts, build_control_json)
from auth.crypto import hash_password
from utils.crypto import canon_engine
from datetime import datetime
from models.security_alert_model import SecurityAlerts
from schemas.v1.alerts_schema import GetAlertsResponse, AlertData
from auth import rbac   # v9.3 organization / agent scope
from auth.rbac import Principal, require

agent_management_router = APIRouter()






@agent_management_router.get("/get-agents" , response_model = standard_success_response[GetAgentsResponse] , status_code = 200)
async def getAgents(db: AsyncSession = Depends(get_async_db) , user:dict = Depends(verify_token),
                    p: Principal = Depends(require("*"))):
    """Lists every enrolled agent (name, MAC, hostname, IPs, OS, release, version, architecture, active
    flag, status, group name and id (both null when the agent is in no group or its group was
    deleted), last_seen — when it last answered a status ping or sent events, UTC, null if
    never; v9.1: agent_version (the RADIS-Agent's own version, null for agents older than 9.1),
    update_available (the current release for its OS is newer), update_state / update_job_id (its
    latest upgrade job: queued, sent, downloading, installing, restarting, verifying, done, failed,
    rolled_back, offline, skipped, cancelled; null if never upgraded from the console)) together with counts of agents by status (active, disconnected, pending,
    never_connected), by operating system and by group. v9.3: only the agents of the caller's organization and
    scope (sites / groups / agents) are listed and counted."""


    agents_list = []
    group_dict = {}
    agent_group_count = {}
    agent_status_count = {}
    agent_os_count = {}

    agent_status_count["total"] = 0


    group_result = await db.execute(select(AgentGroups))
    existing_groups = group_result.scalars().all()
    group_dict = {g.id : g.group_name for g in existing_groups}

    result = await db.execute(rbac.scope_query(select(Agents), p, Agents.agent_name))   # v9.3 scope
    existing_agents = result.scalars().all()

    # v9.1: current release per OS + latest upgrade job per agent → version / update_available / update_state
    from agent_updates import releases as _rel, service as _upd
    _current = await _rel.current_by_os(db)
    _jobs = await _upd.latest_jobs_by_agent(db)

    for agent in existing_agents:
        _cur = _current.get(_upd.os_key(agent.os) or "")
        _job = _jobs.get(agent.agent_name)
        g_name = group_dict.get(agent.group_id , None)
        if g_name:
            if agent_group_count.get(g_name):
                agent_group_count[g_name] +=1
            else:
                agent_group_count[g_name] = 1

        agent_os = agent.os
        agent_os = agent_os.lower() if agent_os else None
        if agent_os and agent_os_count.get(agent_os):
            agent_os_count[agent_os] +=1
        elif agent_os:
            agent_os_count[agent_os] = 1

        status = agent.status
        if status:
            if agent_status_count.get(status):
                agent_status_count[status] +=1
            else:
                agent_status_count[status] = 1
            
            agent_status_count["total"] +=1

        curr_agent = AgentData(
            id = agent.id,
            agent_name = agent.agent_name,
            mac_address = agent.mac_address, 
            host_name = agent.host_name,
            main_ip = agent.main_ip,
            all_ips = agent.all_ips,
            os = agent.os,
            release = agent.release,
            version = agent.version,
            machine_architecture = agent.machine_architecture,
            is_active = agent.is_active,
            status = agent.status,
            group_name = g_name,
            group_id = agent.group_id if g_name else None,
            last_seen = agent.last_seen_at,
            agent_version = agent.agent_version,
            decommission = agent.decommission,
            update_available = bool(_cur and agent.agent_version and _rel.newer(_cur.version, agent.agent_version)),
            update_state = _job.state if _job else None,
            update_job_id = _job.id if _job else None,
        ) 
        agents_list.append(curr_agent)
    agent_os_count = [AgentOSCount(os_name = k , os_count = v) for k , v in agent_os_count.items()]
    agent_group_count = [AgentGroupCount(group_name = k , group_count = v) for k , v in agent_group_count.items()]
    agent_status_count = AgentStatusCount(
        total = agent_status_count.get("total"),
        active = agent_status_count.get("active" , 0),
        disconnected = agent_status_count.get("disconnected" , 0),
        pending = agent_status_count.get("pending" , 0),
        never_connected = agent_status_count.get("never_connected" , 0),
    )
    res_data = GetAgentsResponse(
        agent_status_count = agent_status_count,
        agent_os_count = agent_os_count,
        agent_group_count = agent_group_count,
        agents = agents_list
    )
    
    return standard_success_response(data = res_data , message = "Agents Data Fetched successfully")








@agent_management_router.get("/available-services", response_model = standard_success_response[AvailableEnginesResponse] , status_code=200)
async def get_available_services(agent_name: str = Query() ,  db: AsyncSession = Depends(get_async_db)):
    """Asks the agent over MQTT (`list_services`, default 30 s timeout) which service engines it can
    monitor, and returns them keyed by engine with the credentials already stored for that agent
    (service name and active flag) under each; 504 if the agent does not respond."""
    agent_name = agent_name.strip()

    result = await mqtt_request(agent_name=agent_name, command =  "list_services")
    
    if result is None:
        raise HTTPException(504, "Agent did not respond (may be offline)")
    
    result = result.get("result")
    engines = [r.get("engine") for r in result]
    res = await db.execute(select(CredentialStorage).where(CredentialStorage.agent_name == agent_name))
    res = res.scalars().all()

    curr_services = {e : [] for e in engines}
    for s in res:
        engine = s.engine
        this_service = {
            "service_name" : s.service_name,
            "is_active" : s.is_active
        }
        curr_services.setdefault(engine, []).append(this_service)

    data_res = AvailableEnginesResponse(available_engines=curr_services)
    return standard_success_response(data = data_res , message = "Available services fetched successfully")








@agent_management_router.get("/toggle_status", response_model = standard_success_response , status_code=200)
async def toggle_Status(agent_name: str = Query() ,action: str = Query(), db: AsyncSession = Depends(get_async_db)):
    """Pauses or resumes an agent: sends `update_status` with the requested `action` (pause or active) to
    the agent over MQTT (default 30 s timeout) and, on a reply, stores that status on the agent row.
    400 for any other action; 504 if a known agent does not respond; an unknown agent returns no data."""
    agent_name = agent_name.strip()
    action = action.strip()
    valid_actions = ["pause" , "active"]
    if action in valid_actions:
        result = await db.execute(select(Agents).where(Agents.agent_name == agent_name))
        existing_agent = result.scalars().one_or_none()
        if existing_agent:

            result = await mqtt_request(agent_name=agent_name, command = "update_status" , args = {"status" : action})
        
            if result is None:
                raise HTTPException(504, "Agent did not respond (may be offline)")
            existing_agent.status = action
            await db.commit()
        return standard_success_response(data = result , message = "Status changed successfully")

    else:
        raise  HTTPException(400, "Invalid command , accepts: [pause , active]")
    


@agent_management_router.get("/running_threads", response_model = standard_success_response , status_code=200)
async def getRunningThreads(agent_name: str = Query()):
    """Asks the agent over MQTT (`list_threads`, default 30 s timeout) for its currently running monitor
    threads and returns the agent's reply unchanged; 504 if the agent does not respond."""
    agent_name = agent_name.strip()

    result = await mqtt_request(agent_name=agent_name, command = "list_threads")
    
    if result is None:
        raise HTTPException(504, "Agent did not respond (may be offline)")
    return standard_success_response(data = result , message = "got running threads successfully")

   




@agent_management_router.get("/is-valid-agent-name" ,  response_model = standard_success_response[IsValidAgentNameResponse] , status_code = 200)
async def is_valid_agent_name(agent_name:str = Query() , db: AsyncSession = Depends(get_async_db)):
    """Checks whether an agent name is still free before installation: returns valid=true when no agent
    row has that name, and 401 when one already exists."""

    agent_name = agent_name.strip()
    result = await db.execute(select(Agents).where(Agents.agent_name == agent_name))
    existing_user = result.scalars().first()

    if existing_user:
        raise HTTPException(status_code=401, detail="Agent already exists with this name")
    
    res_data = IsValidAgentNameResponse(valid = True)

    return standard_success_response(data = res_data , message = "Agents name is Valid")




@agent_management_router.get("/existing-groups" ,  response_model = standard_success_response[ExistingGroupsResponse] , status_code = 200)
async def existing_group(db: AsyncSession = Depends(get_async_db), p: Principal = Depends(require("*"))):
    """Lists the agent groups of the caller's organization as id and name, for assigning agents to a group at
    install time (v9.3: users limited to some sites / groups / agents get only the groups they can see)."""

    group_result = await db.execute(rbac.scope_groups(select(AgentGroups), p))   # v9.3 organization
    existing_groups = [g for g in group_result.scalars().all() if rbac.group_visible(p, g.id)]

    group_list = [ExistingGroup(group_id = g.id , group_name= g.group_name) for g in existing_groups]

    res_data = ExistingGroupsResponse(groups = group_list)

    return standard_success_response(data = res_data , message = "Existing groups get Successfully")



@agent_management_router.get("/agent-installation-command" ,  response_model = standard_success_response[AgentInstallationCommandResponse] , status_code = 200)
async def agent_installation_command(os : str,
                                     agent_name: str,
                                     server_ip : Optional[str] = None,
                                     group_name : Optional[str] = "None",
                                     server: Optional[str] = None,
                                     request: Request = None,
                                     db: AsyncSession = Depends(get_async_db),
                                     user:dict = Depends(verify_admin_token)):
    """Builds the copy-paste install commands carrying ONE one-time enrollment token (admin only, audited).

    v9.3: `server` is the address picked on the Installation page (GET /agents/install/addresses; the
    older `server_ip` is accepted as its alias). It sets the download / enrollment URL (PUBLIC_BASE_URL
    when it is that host, else PUBLIC_BASE_URL's — or the browser's — scheme and port with that host) and
    is stored with the token, so POST /agent-enroll hands it to the agent as its MQTT host (SERVER_IP in
    the agent's .env). Without it: PUBLIC_BASE_URL, else the browser's address, and MQTT_PUBLIC_HOST.

    Returns `installation_command` (the one for `os`: PowerShell for windows, bash for linux) and
    `commands`: shell-labelled cards {id, os, shell, label, command, what} for Windows PowerShell, Windows
    cmd.exe and Linux bash (all ASCII, quotes balanced), plus server_url, mqtt_host, warnings and
    expires_minutes. 422 for an agent / group name outside [A-Za-z0-9._-] or a bad address; 409 when
    an installed agent already has that name. macOS has no agent (os=mac → 422).
    v9.3: the agent joins the organization the caller works in (a super admin working across all
    organizations: their own); 409 when group_name belongs to another organization.
    """
    from agent_install import commands as CMD
    from agent_install.addresses import split_host
    agent_name = (agent_name or "").strip()
    if not agent_name or len(agent_name) > 128 or not all(c.isalnum() or c in "-_." for c in agent_name):
        raise HTTPException(status_code=422, detail="agent_name may contain letters, digits, '-', '_' and '.' only")
    if os not in ("windows", "linux"):
        raise HTTPException(status_code=422, detail="os must be windows or linux - " + CMD.MAC_NOTE)
    group_arg = group_name if group_name not in (None, "", "None") else ""
    if not CMD.SAFE_VALUE.match(group_arg or ""):
        raise HTTPException(status_code=422, detail="group_name may contain letters, digits, '-', '_' and '.' only")

    existing = (await db.execute(select(Agents).where(Agents.agent_name == agent_name))).scalars().first()
    if existing and existing.mac_address:
        raise HTTPException(status_code=409, detail="Agent already installed with this name; choose another name")
    _p = rbac.current_principal()   # v9.3: a group name of another organization cannot be reused
    if _p is not None and group_name not in (None, "", "None"):
        _g = (await db.execute(select(AgentGroups).where(AgentGroups.group_name == group_name))).scalars().first()
        if _g and (_g.org_id or _p.default_org_id) != (_p.org_id or _p.home_org_id):
            raise HTTPException(status_code=409, detail="This group name is used by another organization; choose another name")

    chosen = (server or server_ip or "").strip() or None
    try:
        base = CMD.base_url_for(chosen, public_base_url=settings.public_base_url, browser_origin=CMD.origin_of(request))
    except ValueError as e:
        raise HTTPException(status_code=422, detail=str(e)) from None
    mqtt_host = split_host(chosen) if chosen else None

    token = await mint_enrollment(db, agent_name=agent_name, group_name=group_name,
                                  created_by=user.get("email"), mqtt_host=mqtt_host)
    cards = CMD.install_cards(base, agent_name, token, group_arg)

    await audit(db, request, action="agent.install_command", actor=user, target_type="agent",
                target_id=agent_name, detail={"os": os, "group": group_arg or None, "server": mqtt_host, "url": base})
    by_id = {c["id"]: c["command"] for c in cards}
    res_data = AgentInstallationCommandResponse(
        installation_command = by_id["install-windows-powershell"] if os == "windows" else by_id["install-linux-bash"],
        commands = cards,
        server_url = base,
        mqtt_host = mqtt_host or settings.advertised_mqtt_host,
        mqtt_port = settings.advertised_mqtt_port,
        warnings = CMD.url_warnings(base, mqtt_host),
        expires_minutes = settings.enroll_token_ttl_minutes)
    return standard_success_response(data = res_data , message = "Installation command generated (token valid "
                                     f"for {settings.enroll_token_ttl_minutes} minutes)")

def _credential_data(row) -> "CredentialData":
    """Row -> response model. The password is never included."""
    return CredentialData(
        id=row.id,
        agent_name=row.agent_name,
        engine=row.engine,
        host=row.host,
        port=row.port,
        user_name=row.user_name,
        service_name=row.service_name,
        dbname=row.dbname,
        is_active=row.is_active,
        has_password=bool(row.password_enc),
    )


CATEGORIES = {"databases" : ["postgresql", "mysql", "mariadb", "oracle", "redis", "mongodb"] ,
            "web_servers" : ["nginx" , "apache" , "httpd" , "nginx.exe"] , "app_servers" : ["jboss" , "wildfly", "weblogic"]}   # v9.1: weblogic (REST admin URL)
@agent_management_router.post("/add-credential",
                              response_model=standard_success_response[AddCredentialResponse],
                              status_code=201)
async def add_credential(req: AddCredentialRequest,
                         db: AsyncSession = Depends(get_async_db),):
                        #  user: dict = Depends(verify_token)):
    """Store user_name / password / service_name / dbname for an engine (pre-9.3 generic form; the console
    now uses POST /monitor-credentials). The password is Fernet-encrypted (v9.3; earlier versions stored an
    argon2 hash), never returned. Sends stop + start for the engine's inspector to the agent."""

    # Oracle needs one of these to build a connect string
    verification = await db.execute(select(CredentialStorage).where(
                CredentialStorage.agent_name == req.agent_name,
                CredentialStorage.service_name == req.service_name))
    
    verification = verification.scalars().one_or_none()

    if verification:
        raise HTTPException(status_code=400,
                            detail="service_name already exist in this engine with this agent")

    # Re-posting the same target updates it instead of creating a duplicate.
    result = await db.execute(
        select(CredentialStorage).where(
            CredentialStorage.agent_name == req.agent_name,
            CredentialStorage.engine == req.engine,
            CredentialStorage.host == req.host,
            CredentialStorage.service_name == req.service_name))
    credential = result.scalars().first()

    created = credential is None
    if created:
        credential = CredentialStorage(
            agent_name=req.agent_name,
            engine=req.engine,
            host=req.host,
            service_name=req.service_name)
        db.add(credential)

    credential.user_name = req.user_name
    credential.dbname = req.dbname
    credential.port = req.port
    credential.is_active = True
    if req.password is not None:
        # v9.3: Fernet (reversible with CRED_ENC_KEY) instead of an argon2 hash, so the console can restart
        # the monitor and Test it later (the agent needs the password itself)
        from utils.crypto import encrypt as _encrypt
        credential.password_enc = _encrypt(req.password)

    await db.commit()
    await db.refresh(credential)
    category = "databases" if req.engine in CATEGORIES["databases"] else None
    category = "web_servers" if req.engine in CATEGORIES["web_servers"] else category
    category = "app_servers" if req.engine in CATEGORIES["app_servers"] else category
    starting_args = {
        "category" : category,
        "engine": req.engine,
        "user_name":req.user_name,
        "password": req.password,
        "service_name": req.service_name,
        "dbname": req.dbname,
        "host": req.host,
        "port": req.port
    }
    await mqtt_request(agent_name=req.agent_name, command="stop",args={"engine" : req.engine , "service_name" : req.service_name , "category" : category})
    result = await mqtt_request(agent_name=req.agent_name, command="start",args=starting_args )

    res_data = AddCredentialResponse(
        credential=_credential_data(credential),
        created=created)
    return standard_success_response(data=res_data,
                                     message="Credential saved successfully")


@agent_management_router.get("/pause-service",
                             response_model=standard_success_response,
                             status_code=200)
async def pause_service(agent_name:str = Query(),
                          service_name : str = Query(),
                          db: AsyncSession = Depends(get_async_db),):
                        #   user: dict = Depends(verify_token)):
    """Pauses one monitored service/inspector on an agent: looks up the credential (404 if missing), sends the `pause` command over MQTT and waits up to AGENT_COMMAND_TIMEOUT (504 when the agent is offline, 409 when it refuses), then marks the credential inactive."""

    credential = await db.execute(select(CredentialStorage).where(
                        CredentialStorage.agent_name == agent_name,
                        CredentialStorage.service_name == service_name))
            
    credential = credential.scalars().one_or_none()
    if not credential:
        raise HTTPException(status_code=404, detail="Credential not found")

    category = "databases" if credential.engine in CATEGORIES["databases"] else None
    category = "web_servers" if credential.engine in CATEGORIES["web_servers"] else category
    category = "app_servers" if credential.engine in CATEGORIES["app_servers"] else category

    res = await mqtt_request(agent_name=agent_name, command="pause",args={"engine" : credential.engine , "service_name" : credential.service_name ,"category" : category})
    if res is None:
        raise HTTPException(504, "Agent did not respond (may be offline)")
    agent_result = res.get("result") if isinstance(res, dict) else None
    if isinstance(agent_result, dict) and agent_result.get("success") is False:
        raise HTTPException(409, f"Agent could not pause {service_name}: {agent_result.get('error')}")
    if res is not None:
        credential.is_active = False
        await db.commit()
        await db.refresh(credential)
    
    return standard_success_response(data=res,
                                     message="Paused successfully")






@agent_management_router.get("/restart-service",
                             response_model=standard_success_response,
                             status_code=200)
async def restart_service(agent_name:str = Query(),
                        service_name : str = Query(),
                        db: AsyncSession = Depends(get_async_db),):
                        #   user: dict = Depends(verify_token)):
    """Restarts one monitored service/inspector on an agent: looks up the credential (404 if missing), sends the `restart` command over MQTT and waits up to AGENT_COMMAND_TIMEOUT (504 when the agent is offline, 409 when it refuses), then marks the credential active again."""

    credential = await db.execute(select(CredentialStorage).where(
                        CredentialStorage.agent_name == agent_name,
                        CredentialStorage.service_name == service_name))
            
    credential = credential.scalars().one_or_none()
    if not credential:
        raise HTTPException(status_code=404, detail="Credential not found")

    category = "databases" if credential.engine in CATEGORIES["databases"] else None
    category = "web_servers" if credential.engine in CATEGORIES["web_servers"] else category
    category = "app_servers" if credential.engine in CATEGORIES["app_servers"] else category

    res = await mqtt_request(agent_name=agent_name, command="restart",args={"engine" : credential.engine , "service_name" : credential.service_name ,"category" : category})
    if res is None:
        raise HTTPException(504, "Agent did not respond (may be offline)")
    agent_result = res.get("result") if isinstance(res, dict) else None
    if isinstance(agent_result, dict) and agent_result.get("success") is False:
        raise HTTPException(409, f"Agent could not restart {service_name}: {agent_result.get('error')}")
    if res is not None:
        credential.is_active = True
        await db.commit()
        await db.refresh(credential)
    
    return standard_success_response(data=res,
                                     message="Restarted successfully")



@agent_management_router.delete("/delete-credential", status_code=200)
async def delete_credential(agent_name: str = Query(),
                            service_name: str = Query(),
                            db: AsyncSession = Depends(get_async_db),):
                            # user: dict = Depends(verify_token)):
    """Remove a stored credential."""

    credential = await db.execute(select(CredentialStorage).where(
                    CredentialStorage.agent_name == agent_name,
                    CredentialStorage.service_name == service_name))
        
    credential = credential.scalars().one_or_none()
    if not credential:
        raise HTTPException(status_code=404, detail="Credential not found")
    category = "databases" if credential.engine in CATEGORIES["databases"] else None
    category = "web_servers" if credential.engine in CATEGORIES["web_servers"] else category
    category = "app_servers" if credential.engine in CATEGORIES["app_servers"] else category
    result = await mqtt_request(agent_name=credential.agent_name, command="stop",args={"engine" : credential.engine ,  "service_name" : credential.service_name, "category" : category} , timeout=10.0)
    await db.delete(credential)
    await db.commit()

    return standard_success_response(data={"service_name": service_name},
                                     message="Credential deleted successfully")

SEVERITY_LABEL = {1: "informational", 2: "low", 3: "medium", 4: "high", 5: "critical"}
 
 
@agent_management_router.get(
    "/get-alerts",
    response_model=standard_success_response[GetAlertsResponse],
    status_code=200)
async def get_alerts(
    category: Optional[str] = Query(None, description="file | process | network | authentication | usb | database"),
    severity: Optional[int] = Query(None, ge=1, le=5, description="1=info 2=low 3=medium 4=high 5=critical"),
    severity_min: Optional[int] = Query(None, ge=1, le=5, description="is level se upar ke alerts"),
    agent_name: Optional[str] = Query(None),
    from_dt: Optional[datetime] = Query(None, description="is date/time ke baad (last_seen)"),
    to_dt: Optional[datetime] = Query(None, description="is date/time se pehle (last_seen)"),
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200, description="ek page me kitne alerts"),
    show_muted: bool = Query(False, description="v9.3: include detections an Events allowlist entry muted"),
    muted_only: bool = Query(False, description="v9.3: only the muted detections"),
    db: AsyncSession = Depends(get_async_db),
    # user: dict = Depends(verify_token),
    p: Principal = Depends(require(("events", "soc", "overview"))),
):
    """Sigma security alerts (and the detection engine's), newest last_seen first, paged (page, page_size):
    optional category, severity (exact), severity_min, agent_name and from_dt / to_dt (last_seen) filters, with
    the total for paging. v9.3: limited to the agents of the caller's organization and scope (alerts without an
    agent only for users who see the whole Default organization); detections muted by an Events allowlist entry
    are left out unless `show_muted` (both) or `muted_only`; each row carries `muted`, `allowlist_id`, `status`."""
 
    filters = []
    if rbac.agent_clause(p, SecurityAlerts.agent_name) is not None:   # v9.3 scope
        filters.append(rbac.agent_clause(p, SecurityAlerts.agent_name))
    if muted_only:
        filters.append(SecurityAlerts.muted.is_(True))
    elif not show_muted:
        filters.append(SecurityAlerts.muted.isnot(True))
    if category:
        filters.append(SecurityAlerts.category == category.strip().lower())
    if severity is not None:
        filters.append(SecurityAlerts.severity == severity)
    if severity_min is not None:
        filters.append(SecurityAlerts.severity >= severity_min)
    if agent_name:
        filters.append(SecurityAlerts.agent_name == agent_name)
    if from_dt:
        filters.append(SecurityAlerts.last_seen >= from_dt)
    if to_dt:
        filters.append(SecurityAlerts.last_seen <= to_dt)
 
    # total (pagination ke liye)
    count_q = select(func.count()).select_from(SecurityAlerts)
    if filters:
        count_q = count_q.where(*filters)
    total = (await db.execute(count_q)).scalar() or 0
 
    # page ka data — naye alerts pehle
    q = select(SecurityAlerts)
    if filters:
        q = q.where(*filters)
    q = q.order_by(desc(SecurityAlerts.last_seen)) \
         .limit(page_size).offset((page - 1) * page_size)
 
    rows = (await db.execute(q)).scalars().all()
 
    alerts = []
    for r in rows:
        d = AlertData.model_validate(r)
        d.severity_label = SEVERITY_LABEL.get(r.severity, "unknown")   # number + label dono
        alerts.append(d)
 
    res_data = GetAlertsResponse(
        total=total, page=page, page_size=page_size, alerts=alerts)
    return standard_success_response(data=res_data, message="Alerts fetched successfully")

@agent_management_router.get(
    "/alerts-summary",
    status_code=200)
async def alerts_summary(
    db: AsyncSession = Depends(get_async_db),
    user: dict = Depends(verify_token),
    p: Principal = Depends(require(("events", "soc", "overview"))),
):
    """Counts security alerts grouped by severity and by rule id (most frequent first), plus the overall total, from the security_alerts table — the numbers behind the alert widgets on the dashboard. v9.3: only alerts of the caller's organization and agent scope; detections muted by an Events allowlist entry are not counted (`muted` gives their number)."""
    _sa = lambda q: rbac.scope_query(q, p, SecurityAlerts.agent_name)   # noqa: E731  v9.3 scope
 
    by_sev = (await db.execute(
        _sa(select(SecurityAlerts.severity, func.count()))
        .where(SecurityAlerts.muted.isnot(True))
        .group_by(SecurityAlerts.severity)
        .order_by(SecurityAlerts.severity.desc())
    )).all()
 
    by_rule = (await db.execute(
        _sa(select(SecurityAlerts.rule_id, func.count().label("c")))
        .where(SecurityAlerts.muted.isnot(True))
        .group_by(SecurityAlerts.rule_id)
        .order_by(func.count().desc())
        .limit(10)
    )).all()
 
    total = (await db.execute(_sa(select(func.count()).select_from(SecurityAlerts))
                              .where(SecurityAlerts.muted.isnot(True)))).scalar() or 0
    muted = (await db.execute(_sa(select(func.count()).select_from(SecurityAlerts))
                              .where(SecurityAlerts.muted.is_(True)))).scalar() or 0
 
    return standard_success_response(
        data={
            "total": total,
            "muted": muted,
            "by_severity": [{"severity": s, "count": c} for s, c in by_sev],
            "top_rules":  [{"rule_id": r, "count": c} for r, c in by_rule],
        },
        message="Alerts summary")


@agent_management_router.delete("/agents/{agent_name}", status_code=200)
async def remove_agent_endpoint(agent_name: str, request: Request,
                                uninstall: bool = Query(True, description="tell the agent to uninstall itself when it is online (agent 9.2.1+)"),
                                purge_history: bool = Query(False, description="also delete its event and metric history (kept by default)"),
                                keep_config: bool = Query(False, description="uninstaller keeps the agent's .env on the machine"),
                                force: bool = Query(False, description="remove from the server now even when the machine cannot be reached"),
                                db: AsyncSession = Depends(get_async_db),
                                user: dict = Depends(verify_admin_token)):
    """Remove an agent (v9.2.1, admin): optionally uninstall it on the machine, revoke its broker account
    and enrollment tokens, delete its state rows (history is kept unless `purge_history`), delete the
    agents row, audit. Returns the per-table report. 404 when the agent does not exist."""
    from agents.decommission import remove_agent
    row = (await db.execute(select(Agents).where(Agents.agent_name == agent_name))).scalars().one_or_none()
    if not row:
        raise HTTPException(status_code=404, detail="Agent not found")
    report = await remove_agent(db, agent_name, uninstall=uninstall, purge_history=purge_history, keep_config=keep_config,
                                force=force, requested_by=user.get("email"))
    await audit(db, request, action="agent.remove.pending" if report.get("pending") else "agent.remove", actor=user,
                target_type="agent", target_id=agent_name,
                detail={"uninstall": report.get("uninstall"), "purge_history": purge_history, "force": force,
                        "deleted": report.get("deleted"), "access": report.get("access")})
    msg = (f"{agent_name}: uninstaller started - the agent is removed once it has stopped (checked for 5 min)"
           if report.get("verifying") else
           f"{agent_name} will be uninstalled and removed as soon as it is reachable" if report.get("pending")
           else f"{agent_name} removed")
    return standard_success_response(data=report, message=msg)


@agent_management_router.delete("/agents/{agent_name}/removal", status_code=200)
async def cancel_agent_removal(agent_name: str, request: Request, db: AsyncSession = Depends(get_async_db),
                               user: dict = Depends(verify_admin_token)):
    """Cancel a pending removal (v9.3, admin): the agent stays. 404 when nothing is pending."""
    from agents.decommission import cancel_pending
    if not await cancel_pending(db, agent_name):
        raise HTTPException(status_code=404, detail="No pending removal for this agent")
    await audit(db, request, action="agent.remove.cancelled", actor=user, target_type="agent", target_id=agent_name)
    return standard_success_response(data={"agent_name": agent_name}, message="removal cancelled")
