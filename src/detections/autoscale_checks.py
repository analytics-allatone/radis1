"""v9.4 WAF HA group autoscaling rules. They are raised by waf_engine/autoscale.py (not by a sweep):

    WAF-AUTOSCALE-FAILED     a scale-out / scale-in action failed (OCI error, node job failed, drain or
                             removal timeout); the group keeps serving with its other nodes and the
                             automatic mode of the group is paused until an admin resumes it
    WAF-AUTOSCALE-RECOMMEND  recommend-only mode (or a manual group): the policy would add / remove
                             nodes now — the alert carries the reasons and, for manual groups, the
                             install command
"""
AUTOSCALE_RULES = [
    {"rule_id": "WAF-AUTOSCALE-FAILED", "name": "WAF autoscaling action failed", "category": "waf", "severity": 4,
     "technique": None,
     "description": "An automatic or console scale-out / scale-in of a WAF HA group failed (Oracle Cloud error, node job "
                    "failed, sites not deployed, drain or removal timeout). The group keeps serving with its other nodes; "
                    "automatic scaling of the group is paused until an admin resumes it. WAF -> Admin -> group -> Scaling "
                    "shows the action's step log.",
     "params": {"window_minutes": 60}},
    {"rule_id": "WAF-AUTOSCALE-RECOMMEND", "name": "WAF autoscaling recommendation", "category": "waf", "severity": 2,
     "technique": None,
     "description": "A WAF HA group's scaling policy in recommend-only mode (or a group without an OCI load balancer) "
                    "would add or remove nodes now. Nothing was changed; the alert carries the reasons and, for manual "
                    "groups, the command for a new node.",
     "params": {"window_minutes": 60}},
    {"rule_id": "WAF-DNS-FAILOVER", "name": "WAF DNS failover changed the group's addresses", "category": "waf", "severity": 3,
     "technique": None,
     "description": "v9.5: a WAF HA group served through DNS only (front door dns): a node stopped answering (or came back) "
                    "and RADIS changed the A / AAAA records of the group's hostnames at the DNS provider, or no node "
                    "was healthy and DNS was left unchanged. Resolvers follow within the record TTL.",
     "params": {"window_minutes": 30}},
]
