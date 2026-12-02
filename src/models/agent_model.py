from sqlalchemy import Boolean, Column,Integer, String, TIMESTAMP
from datetime import datetime , timezone
from db.base import Base
from sqlalchemy.dialects.postgresql import JSONB



class Agents(Base):
    __tablename__ = "agents"

    id = Column(Integer, primary_key=True, autoincrement=True)
    org_id = Column(Integer, nullable=True, index=True)   # v9.3 rbac: owning organization (NULL = Default)
    site_id = Column(Integer, nullable=True, index=True)  # v9.3 rbac: site inside the organization
    agent_name = Column(String ,nullable = False ,  unique = True)
    mac_address = Column(String)
    host_name = Column(String)
    main_ip = Column(String)

    all_ips = Column(JSONB , nullable=True , default=list)
    os = Column(String)
    release = Column(String)
    version = Column(String)
    machine_architecture = Column(String)

    status = Column(String , nullable = True , index = True)
    group_id = Column(Integer , nullable = True)

    is_active = Column(Boolean , default = False)
    created_at = Column(TIMESTAMP, nullable=False, default=lambda: datetime.now(timezone.utc).replace(tzinfo=None))
    deactivated_at = Column(TIMESTAMP, nullable=True)
    # v8.8: when the agent last answered a status ping or sent events (UTC).
    # Set by bots/agent_activity_status.py and the MQTT ingest; db/migrate.py adds it.
    last_seen_at = Column(TIMESTAMP(timezone=True), nullable=True)
    # v9.1: the RADIS-Agent's own version ("9.1.0"), from its status ping / machine_info
    # (`version` above is the OS version it reported). Set by bots/agent_activity_status.py and the ingest.
    agent_version = Column(String, nullable=True)
    # v9.26.0: how the agent is connected to the broker, from its status ping: "tls" | "plain" (NULL = not reported)
    mqtt_transport = Column(String, nullable=True)
    # v9.1: the last self-update outcome the agent reported: {ok, failed, reason, log, at}
    update_report = Column(JSONB, nullable=True)
    # v9.3: a removal waiting for the machine ({"state": "pending"|"manual", "requested_at", "requested_by",
    # "purge_history", "keep_config", "tries", "detail"}); None for normal agents
    decommission = Column(JSONB, nullable=True)
    # v9.4: the Kubernetes cluster / node a node agent (DaemonSet) runs on, from its machine_info (every event)
    k8s_cluster = Column(String, nullable=True, index=True)
    k8s_node = Column(String, nullable=True)



class AgentGroups(Base):
    __tablename__ = "agent_groups"

    id = Column(Integer, primary_key=True, autoincrement=True)
    org_id = Column(Integer, nullable=True, index=True)   # v9.3 rbac: owning organization (NULL = Default)
    site_id = Column(Integer, nullable=True, index=True)  # v9.3 rbac: site inside the organization
    group_name = Column(String ,nullable = False ,  unique = True)




class ServicesCredentials(Base):
    __tablename__ = "services_credentials"

    id = Column(Integer , primary_key=True , autoincrement=True)
    org_id = Column(Integer, nullable=True, index=True)   # v9.3 rbac: owning organization (NULL = Default)
    agent_name = Column(String)
    engine = Column(String)
    service_name = Column(String)
    username = Column(String)
    password = Column(String)
    is_enable = Column(Boolean , default = False)


