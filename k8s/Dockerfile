# GuardLynx node agent image for Kubernetes (v9.4) - the Linux agent as a DaemonSet.
#
# Build context = this folder with the Linux agent binary next to this file:
#   Linux - bash, on a machine with Docker or Podman (x86_64):
#     cd sentinel-agent-main/k8s
#     cp ../src/binaries/linux_agent .            # the current Linux agent release (glibc 2.17 build)
#     docker build -t <registry>/guardlynx/node-agent:9.4.0 .     # or: podman build -t ... .
#     docker push <registry>/guardlynx/node-agent:9.4.0            # or: podman push ...
#   Registries: OCIR <region>.ocir.io/<tenancy-namespace>/..., ECR <account>.dkr.ecr.<region>.amazonaws.com/...,
#   ACR <name>.azurecr.io/..., GCR / Artifact Registry <region>-docker.pkg.dev/<project>/<repo>/...
#   Then download the manifest from Containers -> Kubernetes nodes (or GET /api/v1/containers/k8s/daemonset.yaml)
#   with that image name and `kubectl apply -f` it.
#
# The image holds: the agent binary, crictl (to talk to containerd / CRI-O through the CRI socket the DaemonSet
# mounts) and curl (enrollment). Nothing runs as a server inside it.
FROM oraclelinux:8-slim

ARG CRICTL_VERSION=v1.31.1
ARG CRICTL_ARCH=amd64
# sha256 of crictl-v1.31.1-linux-amd64.tar.gz (published next to the release asset on GitHub); change it with the version
ARG CRICTL_SHA256=0a03ba6b1e4c253d63627f8d210b2ea07675a8712587e697657b236d06d7d231

RUN microdnf install -y curl tar gzip ca-certificates procps-ng iproute \
 && microdnf clean all \
 && curl -fsSL -o /tmp/crictl.tgz "https://github.com/kubernetes-sigs/cri-tools/releases/download/${CRICTL_VERSION}/crictl-${CRICTL_VERSION}-linux-${CRICTL_ARCH}.tar.gz" \
 && echo "${CRICTL_SHA256}  /tmp/crictl.tgz" | sha256sum -c - \
 && tar -C /usr/local/bin -xzf /tmp/crictl.tgz crictl \
 && rm -f /tmp/crictl.tgz \
 && mkdir -p /opt/guardlynx/state

COPY linux_agent /opt/guardlynx/linux_agent
COPY entrypoint.sh /opt/guardlynx/entrypoint.sh
RUN chmod 0755 /opt/guardlynx/linux_agent /opt/guardlynx/entrypoint.sh

LABEL org.opencontainers.image.title="GuardLynx node agent" \
      org.opencontainers.image.description="GuardLynx endpoint agent for Kubernetes nodes (DaemonSet)"

ENTRYPOINT ["/opt/guardlynx/entrypoint.sh"]
