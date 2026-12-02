"""Cloud integrations (v9.0): the Oracle Cloud (OCI) API client without the OCI SDK, and
the provisioning engine that creates WAF gateway VMs + an OCI Network Load Balancer.

    cloud.oci        request signing + the OCI REST calls RADIS uses
    cloud.provision  persistent node / load-balancer jobs driven by a background loop
    cloud.bootstrap  one-time bootstrap codes, cloud-init and the one-line installer
"""
