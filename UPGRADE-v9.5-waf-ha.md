# RADIS v9.5 — WAF HA on any cloud: front doors, AWS / Azure / Google Cloud nodes, faster scaling

WAF → Admin → an HA group → **Front door & clouds** decides how visitors reach the group's WAF nodes and where
RADIS creates them. The **Scaling** tab has a new **Warm pool** setting.

## 1. Front doors

| Front door | What sends visitors to the nodes | Where it works | Client address at the WAF |
|---|---|---|---|
| **Cloud load balancer** | Oracle Cloud: the Network Load Balancer RADIS creates (as in 9.0–9.4). AWS / Azure / Google Cloud: **your** load balancer — RADIS creates the VMs and registers them in it | OCI, AWS, Azure, GCP | NLB preserves it (OCI); AWS NLB / Azure LB / GCP passthrough NLB preserve it, ALB / HTTP LBs need *Trusted proxies* |
| **RADIS LB pair** | Two small RADIS nodes (`--role lb`) share a keepalived virtual IP and pass every connection, TLS untouched, to the WAF nodes on 8080 / 8443 with the PROXY protocol | any cloud, on-prem, mixed | yes (PROXY protocol, trusted only from the LB nodes) |
| **DNS only** | The hostnames resolve to every healthy node's public address; RADIS removes / re-adds a node at your DNS provider | anywhere with an API DNS provider (Cloudflare, GoDaddy, Hostinger) | yes (direct) |
| **Virtual IP** | keepalived on the WAF nodes (active-passive) | same L2 network / OCI secondary IP | yes |
| **Not managed** | you point DNS / your own LB yourself | anywhere | depends |

Groups created before 9.5 show what they already use (NLB → cloud load balancer, active-passive → virtual IP, a DNS
provider → DNS) until you save the tab.

## 2. AWS, Azure and Google Cloud nodes

1. Cloud monitoring → Accounts: add (or reuse) an account of that cloud. The monitoring permissions are read-only;
   creating WAF nodes needs these **in addition**:

   | Cloud | Permissions (scope: the subnet / resource group / project of the WAF nodes) |
   |---|---|
   | AWS | `ec2:RunInstances`, `ec2:CreateTags`, `ec2:DescribeInstances`, `ec2:TerminateInstances`, `ec2:DescribeSubnets`, `ec2:DescribeImages`, `elasticloadbalancing:RegisterTargets`, `elasticloadbalancing:DeregisterTargets` |
   | Azure | *Virtual Machine Contributor* and *Network Contributor* on the resource group of the VMs; `Microsoft.Network/virtualNetworks/subnets/join/action` on the VNet; `Microsoft.Network/loadBalancers/backendAddressPools/join/action` on your load balancer |
   | Google Cloud | *Compute Instance Admin (v1)* on the project (instances and your unmanaged instance group). The VMs get no service account. |

2. Create the load balancer in that cloud (once): AWS — an NLB with two target groups (TCP 80 and TCP 443, target type
   *instance* or *ip*); Azure — a Standard Load Balancer with a backend pool (NIC-based) and rules 80 / 443;
   Google Cloud — an unmanaged instance group in the nodes' zone as the backend of a passthrough Network Load Balancer
   (ports 80 / 443). Health check: TCP 443.
3. Front door & clouds → Cloud = AWS / Azure / Google Cloud → the account → the node template (region / location /
   zone, image, size, subnet, security groups / NSG / network tags, public address, your target groups / backend pool /
   instance group) → the RADIS address the VMs reach → **Save** → **Test the template** (read-only calls).
4. **Add node** (asks first — the cloud bills the VM): preflight → VM → cloud-init bootstrap (RADIS URL + one-time
   code, the same as Oracle Cloud) → gateway online and serving the group's sites → registered in your load balancer.
   Remove node: deregistered (AWS: connection draining by the target group) → VM deleted (Azure: NIC, OS disk and
   public IP too; GCP: boot disk) → gateway unregistered.
5. The Scaling tab works for these groups too (automatic mode creates / removes nodes from the template; scale-in
   deregisters the node, waits for its connections, then deletes it). The warm pool is Oracle Cloud only.

Images: Oracle Linux 8 / 9, Ubuntu 22.04 / 24.04, Rocky / Alma 9, Amazon Linux 2023 (cloud-init required; the
installer installs Podman). Azure needs an SSH public key; RADIS never stores a private key or password.

## 3. RADIS LB pair

1. Front door & clouds → **RADIS LB pair** → virtual IP (a free address in the LB nodes' subnet; on a public cloud a
   secondary private IP the nodes may move, with DNS on its public address) → VRRP router id (different from the WAF
   nodes') → Save.
2. **Add LB node** → primary → run the command on a small Linux server (bash, as root, with the VRRP password):
   ```bash
   curl -fsSL '<RADIS>/api/v1/waf-cloud/bootstrap.sh?code=<one-time code>' | sudo WAF_HA_AUTH_PASS='<VRRP password, 1-8 characters, the SAME on both>' bash
   ```
   then the backup the same way.
3. Re-run setup on every existing WAF node of the group once (bash, as root, in `/opt/guardlynx-waf/gateway`) so it also
   listens on 8080 / 8443 with the PROXY protocol — new nodes get it automatically:
   ```bash
   sudo bash setup-waf.sh --reuse-config --proxy-protocol
   ```
4. Point DNS at the virtual IP. Firewalls: 80 / 443 in on the LB nodes; 8080 / 8443 from the LB nodes to the WAF nodes;
   VRRP (IP protocol 112) between the LB nodes.

The LB nodes balance to WAF nodes that report, are not draining / stopped and serve the group's sites (same client →
same node, passive health: 2 failures → 10 s out). The WAF nodes trust the client address in the PROXY header only
from the LB nodes' addresses and the virtual IP. **The LB pair needs the gateway package 9.5** (the image adds
`libnginx-mod-stream`): WAF → Gateways → Update, or the installer for new nodes.

## 4. DNS only with automatic failover

Front door & clouds → **DNS only** → the DNS provider (WAF → Proxy → DNS providers) → TTL (60 s default) → remove after
*n* failed checks (2) / re-add after *n* good checks (2) → Save. Every 30 s RADIS checks each WAF node (reports
within 90 s, not draining / stopped, serves the group's sites, has a public address — WAF → Gateways) and makes the A /
AAAA records of the group's proxied hostnames exactly the healthy nodes' addresses. DNS is never emptied: with no
healthy node the records stay and **WAF-DNS-FAILOVER** says so. Every change is under Proxy → DNS changes (revertable),
audited (`waf.ha.dns.failover`) and raises WAF-DNS-FAILOVER. **Check now** is a dry run. A *manual* DNS provider gets
the alert with the records to set by hand. `WAF_DNS_FAILOVER=0` turns the loop off.

## 5. Faster scale-out (Oracle Cloud)

The 9.4 timeline of a new node (customer, 9 Nov 2026): VM 1 min, boot 1 min, **Podman install 3 min**, image build 1 min,
load balancer 1 min ≈ 7 min. 9.5:

* **Warm pool** (Scaling → Edit policy → *Warm pool*, 0-10): RADIS keeps that many **stopped** standby nodes. Each is
  built once from the template (serves once, then: backends `isOffline=true`, SOFTSTOP). A scale-out **starts** a
  standby node — START, the same gateway comes back with its sites, backends online — about **1-1.5 min**. A scale-in
  returns the node to the pool (stop, not terminate) while the pool is short. Oracle bills a stopped VM.Standard
  instance for its boot volume only (about 50 GB block storage per node). Standby nodes never raise
  WAF-GATEWAY-DOWN and are not counted as nodes.
* **Earlier load balancer registration**: a new autoscaler node is registered in both backend sets as `isOffline=true`
  as soon as its VM has an address (in parallel with the install) and only switched online when it serves the sites.
* **2 s loops** while a node is being created / woken / parked (10 s otherwise), and a slimmer Podman install
  (`--setopt=install_weak_deps=False --nodocs`, apt `--no-install-recommends`).

Cold scale-out without a pool: about 5 min instead of 7 (the Podman install and the image build still run on a fresh VM).

## 6. Not tested against real systems

AWS / Azure / Google Cloud calls ran against fakes of the documented APIs (request shapes asserted); OCI instance
START / SOFTSTOP and offline backends against the fake OCI service; the LB pair's nginx configurations pass the real
`nginx -t` (stream module, PROXY-protocol site listeners with ModSecurity), but keepalived failover between two LB
nodes and the DNS providers' live APIs were not exercised here. Pilot with the console open.
