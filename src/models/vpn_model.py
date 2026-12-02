"""Site-to-site VPN connections (v9.1, Administration → VPN connections).

VpnConnections — one tunnel from the RADIS server into the customer's network: WireGuard,
                 OpenVPN or IPsec IKEv2 (strongSwan). Everything secret (private keys, PSKs,
                 certificates, the whole .ovpn / wg-quick file, user/password) is Fernet-encrypted
                 in config_enc (CRED_ENC_KEY) and never returned by the API; config_summary holds
                 only what the page may show (endpoint, key fingerprints, IDs, proposals).
                 `routes` are the LAN networks sent through the tunnel; `desired` is what the
                 admin asked for (up / down) and `state` what the sidecar reports.
VpnEvents      — the connection's event log (connect / disconnect / handshake lost / errors / tests).
"""
from sqlalchemy import Column, Integer, String, Text, Boolean, BigInteger, TIMESTAMP, Index, func
from sqlalchemy.dialects.postgresql import JSONB

from db.base import Base


class VpnConnections(Base):
    __tablename__ = "vpn_connections"

    id = Column(Integer, primary_key=True, autoincrement=True)
    org_id = Column(Integer, nullable=True, index=True)   # v9.3 rbac: owning organization (NULL = Default)
    name = Column(String(120), nullable=False, unique=True)
    kind = Column(String(16), nullable=False)                 # wireguard | openvpn | ipsec
    config_enc = Column(Text, nullable=False)                 # Fernet JSON: the parsed secret material (see vpn/parsers.py)
    config_summary = Column(JSONB)                            # non-secret facts: endpoint, address, peer key fingerprint, ids, proposals
    routes = Column(JSONB, nullable=False, default=list)      # ["10.10.0.0/16", ...] — sent through the tunnel
    dns = Column(JSONB, nullable=False, default=list)         # ["10.10.0.53"] optional resolvers for the tunnel
    auto_connect = Column(Boolean, nullable=False, default=True)
    enabled = Column(Boolean, nullable=False, default=True)
    desired = Column(String(8), nullable=False, default="down")   # up | down — what the admin asked for
    state = Column(String(16), nullable=False, default="disconnected")  # disconnected | connecting | connected | error | unknown
    state_since = Column(TIMESTAMP(timezone=True))
    last_error = Column(Text)
    last_fix = Column(Text)                                   # what to do about last_error
    last_status = Column(JSONB)                               # sidecar status: handshake_age_s, rx_bytes, tx_bytes, endpoint, assigned_ip, since
    assigned_ip = Column(String(64))
    endpoint = Column(String(255))
    last_connected_at = Column(TIMESTAMP(timezone=True))
    last_test_at = Column(TIMESTAMP(timezone=True))
    last_test = Column(JSONB)                                 # {target, ping, tcp, traceroute, ok}
    created_by = Column(String(255))
    updated_by = Column(String(255))
    created_at = Column(TIMESTAMP(timezone=True), server_default=func.now())
    updated_at = Column(TIMESTAMP(timezone=True), server_default=func.now(), onupdate=func.now())


class VpnEvents(Base):
    __tablename__ = "vpn_events"

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    connection_id = Column(Integer, nullable=False)
    ts = Column(TIMESTAMP(timezone=True), server_default=func.now(), nullable=False)
    level = Column(String(8), nullable=False, default="info")   # info | warn | error
    event = Column(String(40), nullable=False)                   # connect | connected | disconnect | error | handshake_lost | test | saved | sidecar
    detail = Column(Text)
    actor = Column(String(255))                                  # admin email or "system"

    __table_args__ = (Index("ix_vpn_events_conn_ts", "connection_id", "ts"),)


# ── v9.1.x remote-access server (RADIS as the VPN server) ───────────────

class VpnServer(Base):
    """The one remote-access server (row id 1): OpenVPN or WireGuard that branch offices, laptops
    and agents connect *into*. secrets_enc is one Fernet JSON with the CA key/cert, server key/cert,
    tls-crypt key (OpenVPN) or the server key pair (WireGuard) and the next certificate serial;
    summary holds only fingerprints / public key / expiry for the page."""
    __tablename__ = "vpn_server"

    id = Column(Integer, primary_key=True, autoincrement=True)
    enabled = Column(Boolean, nullable=False, default=False)      # the admin wants it running
    protocol = Column(String(16), nullable=False, default="openvpn")   # openvpn | wireguard
    port = Column(Integer, nullable=False, default=1194)           # UDP, published on sentinel-api (VPN_SERVER_PORT)
    subnet = Column(String(32), nullable=False, default="10.88.0.0/24")
    server_ip = Column(String(32))                                 # the server's tunnel address (subnet + 1)
    public_endpoint = Column(String(255))                          # what clients connect to (public IP / DNS name)
    push_routes = Column(JSONB, nullable=False, default=list)      # extra networks routed to clients (the subnet itself always is)
    dns = Column(JSONB, nullable=False, default=list)
    full_access = Column(Boolean, nullable=False, default=False)   # false = only console / MQTT / syslog ports from the tunnel
    state = Column(String(16), nullable=False, default="stopped")  # stopped | starting | running | error
    state_since = Column(TIMESTAMP(timezone=True))
    last_error = Column(Text)
    last_fix = Column(Text)
    last_status = Column(JSONB)                                    # sidecar: peers, listen, ip_forward, nat, since
    secrets_enc = Column(Text)
    summary = Column(JSONB)                                        # ca_fingerprint, ca_not_after, server_public_key, next_serial
    created_by = Column(String(255))
    updated_by = Column(String(255))
    created_at = Column(TIMESTAMP(timezone=True), server_default=func.now())
    updated_at = Column(TIMESTAMP(timezone=True), server_default=func.now(), onupdate=func.now())


class VpnProfiles(Base):
    """One client of the remote-access server: an agent, a user (laptop / phone) or a site (branch
    router). secret_enc holds the client's key material until the profile is downloaded once, then
    it is erased (the key never leaves the server twice). Revocation = revoked_at set, CRL rebuilt /
    peer removed live."""
    __tablename__ = "vpn_profiles"

    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String(120), nullable=False, unique=True)
    kind = Column(String(8), nullable=False, default="user")      # agent | user | site
    protocol = Column(String(16), nullable=False)                 # openvpn | wireguard (the server's protocol when created)
    cn = Column(String(64), unique=True)                          # OpenVPN certificate common name
    cert_serial = Column(BigInteger)                              # OpenVPN certificate serial (CRL)
    cert_not_after = Column(TIMESTAMP(timezone=True))
    public_key = Column(String(64))                               # WireGuard peer public key
    assigned_ip = Column(String(32), nullable=False)
    secret_enc = Column(Text)                                     # Fernet JSON: {cert, key} or {private_key, preshared_key}; None once downloaded
    downloaded_at = Column(TIMESTAMP(timezone=True))
    downloaded_by = Column(String(255))
    agent_name = Column(String(128))                              # kind agent: the agent that enrolls through this profile
    enroll_token_hash = Column(String(64))                        # kind agent: the enrollment token that may fetch the profile
    created_by = Column(String(255))
    revoked_at = Column(TIMESTAMP(timezone=True))
    revoked_by = Column(String(255))
    connected = Column(Boolean, nullable=False, default=False)
    endpoint = Column(String(255))                                # the peer's real address:port
    last_handshake = Column(TIMESTAMP(timezone=True))
    connected_since = Column(TIMESTAMP(timezone=True))
    rx_bytes = Column(BigInteger)
    tx_bytes = Column(BigInteger)
    created_at = Column(TIMESTAMP(timezone=True), server_default=func.now())
    updated_at = Column(TIMESTAMP(timezone=True), server_default=func.now(), onupdate=func.now())


class VpnServerEvents(Base):
    __tablename__ = "vpn_server_events"

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    ts = Column(TIMESTAMP(timezone=True), server_default=func.now(), nullable=False)
    level = Column(String(8), nullable=False, default="info")    # info | warn | error
    event = Column(String(40), nullable=False)                    # saved | start | running | stop | error | profile_added | downloaded | revoked | peer_up | peer_down | renamed
    profile_id = Column(Integer)
    detail = Column(Text)
    actor = Column(String(255))

    __table_args__ = (Index("ix_vpn_server_events_ts", "ts"),)
