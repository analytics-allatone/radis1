"""Cloud accounts, SSH keys and WAF gateway node / load-balancer jobs (v9.0, Cloud & SSH keys).

CloudAccounts   — an Oracle Cloud (OCI) API key: tenancy / user OCID, fingerprint, region,
                  compartment; the private key (+ passphrase) Fernet-encrypted in key_enc
                  (CRED_ENC_KEY), never returned by the API; launch defaults for new gateways.
SshKeys         — admin SSH public keys; the ones with add_to_gateways go into every gateway
                  VM RADIS creates (instance metadata ssh_authorized_keys).
WafCloudNodes   — one job per gateway node being added to a group: automatic (RADIS
                  creates the VM in OCI) or manual (any server, one-line installer). A
                  persistent state machine (cloud/provision.py) with a step timeline.
WafCloudLbs     — the OCI Network Load Balancer in front of a group (one per group).
"""
from sqlalchemy import Column, Integer, String, Text, Boolean, Float, TIMESTAMP, Index, func
from sqlalchemy.dialects.postgresql import JSONB

from db.base import Base


class CloudAccounts(Base):
    __tablename__ = "cloud_accounts"

    id = Column(Integer, primary_key=True, autoincrement=True)
    org_id = Column(Integer, nullable=True, index=True)   # v9.3 rbac: owning organization (NULL = Default)
    provider = Column(String(16), nullable=False, default="oci")
    name = Column(String(120), nullable=False, unique=True)
    region = Column(String(64), nullable=False)
    tenancy_ocid = Column(String(255), nullable=False)
    user_ocid = Column(String(255), nullable=False)
    fingerprint = Column(String(64), nullable=False)
    compartment_ocid = Column(String(255), nullable=False)
    key_enc = Column(Text, nullable=False)             # Fernet {"private_key": PEM, "passphrase": str|null}
    key_hint = Column(String(120))                     # "RSA 2048 · …3a:34" — never the key
    # {"subnet_id", "shape", "ocpus", "memory_gb", "image_id", "availability_domain",
    #  "assign_public_ip", "boot_volume_gb", "nlb_subnet_id"}
    defaults = Column(JSONB)
    last_test_at = Column(TIMESTAMP(timezone=True))
    last_test_ok = Column(Boolean)
    last_test_error = Column(Text)
    last_test_detail = Column(JSONB)                   # {"user": name, "availability_domains": [...]}
    created_by = Column(String(255))
    updated_by = Column(String(255))
    created_at = Column(TIMESTAMP(timezone=True), server_default=func.now())
    updated_at = Column(TIMESTAMP(timezone=True), server_default=func.now(), onupdate=func.now())


class SshKeys(Base):
    __tablename__ = "ssh_keys"

    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String(120), nullable=False)
    public_key = Column(Text, nullable=False)          # one OpenSSH line: type base64 [comment]
    fingerprint = Column(String(80), nullable=False, unique=True)   # SHA256:…
    key_type = Column(String(40), nullable=False)      # ssh-ed25519 | ssh-rsa | ecdsa-sha2-nistp256 …
    bits = Column(Integer)
    comment = Column(String(255))
    add_to_gateways = Column(Boolean, nullable=False, default=True)
    # v9.15.1: the private half, when an admin stored it so that the console can sign in to the machines this key was
    # attached to. Fernet-encrypted, never returned by the API, never logged.
    private_enc = Column(Text)
    private_by = Column(String(255))
    private_at = Column(TIMESTAMP(timezone=True))
    created_by = Column(String(255))
    created_at = Column(TIMESTAMP(timezone=True), server_default=func.now())
    updated_at = Column(TIMESTAMP(timezone=True), server_default=func.now(), onupdate=func.now())


class WafCloudNodes(Base):
    __tablename__ = "waf_cloud_nodes"

    id = Column(Integer, primary_key=True, autoincrement=True)
    mode = Column(String(16), nullable=False, default="manual")       # automatic | manual
    account_id = Column(Integer)                                      # CloudAccounts.id (automatic)
    group_id = Column(Integer)                                        # WafGatewayGroups.id
    gateway_id = Column(Integer)                                      # WafGateways.id registered for this node
    gateway_name = Column(String(120))
    display_name = Column(String(120))
    # running | waiting | failed | done | removing | remove_failed | removed
    state = Column(String(20), nullable=False, default="running")
    step = Column(String(32))                                         # current / failed step (see cloud/provision.py)
    phase = Column(String(32))                                        # last installer phase reported by the node
    instance_ocid = Column(String(255))
    instance_state = Column(String(32))
    private_ip = Column(String(64))
    public_ip = Column(String(64))
    shape = Column(String(80))
    ocpus = Column(Float)
    memory_gb = Column(Float)
    boot_volume_gb = Column(Integer)
    availability_domain = Column(String(120))
    subnet_id = Column(String(255))
    image_id = Column(String(255))
    assign_public_ip = Column(Boolean)
    ssh_key_ids = Column(JSONB)
    lb_backend = Column(Boolean, nullable=False, default=False)       # add this node to the group's NLB
    setup_args = Column(JSONB)                                        # extra setup-waf.sh arguments (manual / HA)
    control_url = Column(String(500))                                 # RADIS URL the node uses
    bootstrap_sha256 = Column(String(64))                             # one-time code (hash only)
    bootstrap_expires_at = Column(TIMESTAMP(timezone=True))
    bootstrap_used_at = Column(TIMESTAMP(timezone=True))
    # automatic nodes only: the code Fernet-encrypted until the VM has used it, so a launch that
    # is resumed after a restart sends the identical cloud-init (same opc-retry-token → same VM)
    bootstrap_enc = Column(Text)
    bootstrap_key_sha256 = Column(String(64))                         # progress / GeoIP credential issued with the token
    bootstrap_key_expires_at = Column(TIMESTAMP(timezone=True))
    steps = Column(JSONB)                                             # [{ts, step, ok, message}]
    error = Column(Text)
    attempts = Column(Integer, nullable=False, default=0)
    work_request_id = Column(String(255))                             # pending OCI NLB work request
    step_started_at = Column(TIMESTAMP(timezone=True))
    next_run_at = Column(TIMESTAMP(timezone=True))
    autoscale = Column(Boolean, nullable=False, default=False)        # created by the autoscaler
    pool = Column(String(16))                                         # v9.5 warm pool: building | parking | standby | waking
    pool_state = Column(JSONB)                                        # v9.5 park / wake progress (stop / start sent, since)
    provider = Column(String(16))                                     # v9.5: oci (null = oci) | aws | azure | gcp
    cm_account_id = Column(Integer)                                   # v9.5: CloudMonAccounts.id (aws / azure / gcp nodes)
    provider_spec = Column(JSONB)                                     # v9.5: the validated node template (cloud/multicloud.py)
    provider_state = Column(JSONB)                                    # v9.5: provider ids RADIS created (Azure NIC / public IP …)
    created_by = Column(String(255))
    created_at = Column(TIMESTAMP(timezone=True), server_default=func.now())
    updated_at = Column(TIMESTAMP(timezone=True), server_default=func.now(), onupdate=func.now())
    finished_at = Column(TIMESTAMP(timezone=True))

    __table_args__ = (
        Index("ix_waf_cloud_nodes_group", "group_id"),
        Index("ix_waf_cloud_nodes_state", "state"),
    )


class WafCloudLbs(Base):
    __tablename__ = "waf_cloud_lbs"

    id = Column(Integer, primary_key=True, autoincrement=True)
    account_id = Column(Integer, nullable=False)
    group_id = Column(Integer, nullable=False, unique=True)
    nlb_ocid = Column(String(255))
    display_name = Column(String(120))
    state = Column(String(20))                         # planned | CREATING | ACTIVE | UPDATING | FAILED | DELETING | DELETED
    public_ip = Column(String(64))
    subnet_id = Column(String(255))
    # [{"ip": "10.0.1.5", "source": "existing|node", "gateway_id": n, "node_id": n, "state": "planned|added|removing"}]
    backends = Column(JSONB)
    work_request_id = Column(String(255))
    last_error = Column(Text)
    created_by = Column(String(255))
    created_at = Column(TIMESTAMP(timezone=True), server_default=func.now())
    updated_at = Column(TIMESTAMP(timezone=True), server_default=func.now(), onupdate=func.now())
