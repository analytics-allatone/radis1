"""AWS without boto: Signature Version 4 + the handful of read-only APIs cloud monitoring needs.

Signing (sigv4): canonical request = method, canonical URI, canonical query (keys sorted, RFC 3986
encoding), canonical headers (lower-case, trimmed, inner spaces collapsed, sorted), signed headers,
hashed payload; string to sign = AWS4-HMAC-SHA256, x-amz-date, <date>/<region>/<service>/aws4_request,
hex(sha256(canonical request)); kSigning = HMAC chain over the secret ("AWS4"+secret → date → region →
service → "aws4_request"). The unit tests (tests/test_cloudmon_signers.py) reproduce the official SigV4
test suite vectors (get-vanilla, get-vanilla-query-order-key-case, post-vanilla-query,
post-x-www-form-urlencoded, get-header-value-trim: canonical request, string to sign and signature)
from https://github.com/awslabs/aws-c-auth/tree/main/tests/aws-signing-test-suite/v4 (the suite AWS
publishes with its "Signature Version 4 signing examples" documentation).

Wire protocols used (every request body / parameter checked against the API reference pages named
in the method docstrings; nothing here was run against a real AWS account by RADIS):
    Query API (XML)   POST / with Action & Version form-encoded — EC2 2016-11-15, RDS 2014-10-31,
                      ELBv2 2015-12-01, CloudWatch 2010-08-01, STS 2011-06-15
    JSON 1.1          POST / with X-Amz-Target — CloudTrail (CloudTrail_20131101), Cost Explorer
                      (AWSInsightsIndexService, endpoint ce.us-east-1.amazonaws.com)
    REST JSON         Lambda /2015-03-31/functions, GuardDuty /detector…, Security Hub /findings
    REST XML          S3 GET / (ListBuckets), GET /?policyStatus, GET /?acl
Throttling (429, ThrottlingException, Throttling, RequestLimitExceeded, TooManyRequestsException) and
5xx are retried with backoff through the Budget; AccessDenied / UnauthorizedOperation / AuthFailure /
InvalidClientTokenId are reported as permission / auth errors with the policy to add.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone, date
from typing import Any, Optional
from urllib.parse import quote, urlencode

import httpx

from cloudmon.base import (Budget, BudgetExhausted, CloudError, Collected, Cost, Event, Finding, Flow, Metric, Resource, parse_ts, sev_name,
                           cidr_is_world, port_range_hits_sensitive, now)

ALGO = "AWS4-HMAC-SHA256"
EMPTY_SHA = hashlib.sha256(b"").hexdigest()
THROTTLE_CODES = {"Throttling", "ThrottlingException", "RequestLimitExceeded", "TooManyRequestsException",
                  "RequestThrottled", "RequestThrottledException", "SlowDown", "LimitExceededException", "ProvisionedThroughputExceededException"}
AUTH_CODES = {"InvalidClientTokenId", "AuthFailure", "SignatureDoesNotMatch", "InvalidAccessKeyId", "ExpiredToken",
              "UnrecognizedClientException", "InvalidSignatureException", "IncompleteSignature"}
PERM_CODES = {"AccessDenied", "AccessDeniedException", "UnauthorizedOperation", "UnauthorizedAccess", "InvalidAccessException"}
REGION_RE = re.compile(r"^[a-z]{2}(-gov)?(-iso[a-z]?)?-[a-z]+-\d$")
DEFAULT_REGIONS = ["us-east-1"]
PERIOD = 300

# the read-only policy the UI documents (kept here so the API can serve it)
IAM_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{"Sid": "GuardLynxCloudMonitoringReadOnly", "Effect": "Allow", "Action": [
        "sts:GetCallerIdentity", "ec2:DescribeInstances", "ec2:DescribeSecurityGroups", "ec2:DescribeVolumes",
        "ec2:DescribeRegions", "rds:DescribeDBInstances", "elasticloadbalancing:DescribeLoadBalancers",
        "elasticloadbalancing:DescribeTargetGroups", "elasticloadbalancing:DescribeTargetHealth",
        "s3:ListAllMyBuckets", "s3:GetBucketPolicyStatus", "s3:GetBucketAcl", "lambda:ListFunctions",
        "cloudwatch:GetMetricData", "cloudtrail:LookupEvents", "guardduty:ListDetectors", "guardduty:ListFindings",
        "guardduty:GetFindings", "securityhub:GetFindings", "ce:GetCostAndUsage", "iam:ListUsers", "iam:ListAccessKeys", "sqs:ListQueues",
        "sqs:GetQueueAttributes", "elasticache:DescribeCacheClusters", "eks:ListClusters", "eks:DescribeCluster", "logs:DescribeLogGroups",
        "logs:FilterLogEvents", "rds:DescribeDBLogFiles", "rds:DownloadDBLogFilePortion"], "Resource": "*"}],
}


@dataclass
class AwsCredentials:
    access_key_id: str
    secret_access_key: str
    session_token: Optional[str] = None


# ── SigV4 ────────────────────────────────────────────────────────────────────
def _uri_encode(s: str, slash: bool = True) -> str:
    return quote(s, safe="-_.~" + ("/" if slash else ""))


def canonical_uri(path: str, service: str) -> str:
    """S3 encodes the path once (as sent); every other service encodes each segment twice
    (Amazon's "normalize" rule of the signing documentation)."""
    path = path or "/"
    if service == "s3":
        return _uri_encode(path)
    segs = [_uri_encode(_uri_encode(seg, False), False) for seg in path.split("/")]
    out = "/".join(segs)
    return out if out.startswith("/") else "/" + out


def canonical_query(query: str) -> str:
    if not query:
        return ""
    pairs = []
    for part in query.split("&"):
        if not part:
            continue
        k, _, v = part.partition("=")
        from urllib.parse import unquote
        pairs.append((_uri_encode(unquote(k), False), _uri_encode(unquote(v), False)))
    pairs.sort()
    return "&".join(f"{k}={v}" for k, v in pairs)


def canonical_headers(headers: dict) -> tuple[str, str]:
    items = sorted((k.lower().strip(), " ".join(str(v).strip().split())) for k, v in headers.items())
    return "".join(f"{k}:{v}\n" for k, v in items), ";".join(k for k, _ in items)


def canonical_request(method: str, path: str, query: str, headers: dict, payload_hash: str, service: str) -> str:
    ch, signed = canonical_headers(headers)
    return "\n".join([method.upper(), canonical_uri(path, service), canonical_query(query), ch, signed, payload_hash])


def string_to_sign(amz_date: str, scope: str, creq: str) -> str:
    return "\n".join([ALGO, amz_date, scope, hashlib.sha256(creq.encode()).hexdigest()])


def signing_key(secret: str, day: str, region: str, service: str) -> bytes:
    k = hmac.new(("AWS4" + secret).encode(), day.encode(), hashlib.sha256).digest()
    for part in (region, service, "aws4_request"):
        k = hmac.new(k, part.encode(), hashlib.sha256).digest()
    return k


def sigv4(method: str, url: httpx.URL, headers: dict, body: bytes, creds: AwsCredentials, region: str, service: str,
          when: Optional[datetime] = None, sign_body: bool = False) -> dict:
    """Returns the headers to send: the given ones + host, x-amz-date, x-amz-security-token (session),
    x-amz-content-sha256 (S3 / sign_body) and Authorization. `headers` names are lower-cased."""
    when = when or datetime.now(timezone.utc)
    amz_date = when.strftime("%Y%m%dT%H%M%SZ")
    day = amz_date[:8]
    h = {k.lower(): v for k, v in headers.items()}
    h["host"] = url.netloc.decode() if isinstance(url.netloc, bytes) else str(url.netloc)
    h["x-amz-date"] = amz_date
    if creds.session_token:
        h["x-amz-security-token"] = creds.session_token
    payload_hash = hashlib.sha256(body or b"").hexdigest()
    if sign_body or service == "s3":
        h["x-amz-content-sha256"] = payload_hash
    scope = f"{day}/{region}/{service}/aws4_request"
    raw = url.raw_path.decode() if isinstance(url.raw_path, bytes) else str(url.raw_path)
    path, _, query = raw.partition("?")
    creq = canonical_request(method, path, query, h, payload_hash, service)
    sts = string_to_sign(amz_date, scope, creq)
    sig = hmac.new(signing_key(creds.secret_access_key, day, region, service), sts.encode(), hashlib.sha256).hexdigest()
    _, signed = canonical_headers(h)
    h["authorization"] = f"{ALGO} Credential={creds.access_key_id}/{scope}, SignedHeaders={signed}, Signature={sig}"
    return h


# ── XML helpers (Query API answers) ──────────────────────────────────────────
def _strip_ns(el: ET.Element) -> ET.Element:
    for e in el.iter():
        if "}" in e.tag:
            e.tag = e.tag.split("}", 1)[1]
    return el


def parse_xml(text: str) -> ET.Element:
    try:
        return _strip_ns(ET.fromstring(text))
    except ET.ParseError as e:
        raise CloudError("aws", None, "BadXml", f"unreadable XML answer: {e}") from None


def xt(el: Optional[ET.Element], path: str) -> Optional[str]:
    if el is None:
        return None
    f = el.find(path)
    return f.text if f is not None else None


def xlist(el: Optional[ET.Element], path: str) -> list[ET.Element]:
    return [] if el is None else el.findall(path)


def xtags(el: Optional[ET.Element], path: str = "tagSet/item") -> dict:
    out = {}
    for it in xlist(el, path):
        k = xt(it, "key") or xt(it, "Key")
        if k:
            out[k] = xt(it, "value") or xt(it, "Value") or ""
    return out


def flatten(prefix: str, value: Any, out: dict) -> dict:
    """Query-API nesting: lists → prefix.member.N (or prefix.N for EC2), dicts → prefix.Key."""
    if isinstance(value, dict):
        for k, v in value.items():
            flatten(f"{prefix}.{k}" if prefix else k, v, out)
    elif isinstance(value, (list, tuple)):
        for i, v in enumerate(value, 1):
            flatten(f"{prefix}.member.{i}" if not prefix.endswith("]") else f"{prefix[:-1]}.{i}", v, out)
    elif isinstance(value, bool):
        out[prefix] = "true" if value else "false"
    elif value is not None:
        out[prefix] = str(value)
    return out


def ec2_params(action: str, filters: Optional[dict] = None, **kw) -> dict:
    """EC2 uses Filter.N.Name / Filter.N.Value.M (no 'member')."""
    p = {"Action": action, "Version": "2016-11-15"}
    for i, (name, vals) in enumerate((filters or {}).items(), 1):
        p[f"Filter.{i}.Name"] = name
        for j, v in enumerate(vals if isinstance(vals, (list, tuple)) else [vals], 1):
            p[f"Filter.{i}.Value.{j}"] = str(v)
    p.update({k: v for k, v in kw.items() if v is not None})
    return p


# ── client ───────────────────────────────────────────────────────────────────
class AwsClient:
    """Async AWS client over httpx. `transport` lets tests plug httpx.MockTransport; every request
    goes through the Budget (count + throttling backoff)."""

    def __init__(self, creds: AwsCredentials, budget: Optional[Budget] = None, transport=None, timeout: float = 30.0,
                 max_attempts: int = 4):
        self.creds = creds
        self.budget = budget or Budget("aws")
        self.max_attempts = max_attempts
        self._http = httpx.AsyncClient(transport=transport, timeout=httpx.Timeout(timeout, connect=10.0),
                                       headers={"user-agent": "GuardLynx-CloudMon/9.1"})

    async def __aenter__(self):
        return self

    async def __aexit__(self, *a):
        await self.aclose()

    async def aclose(self):
        await self._http.aclose()

    @staticmethod
    def endpoint(service: str, region: str) -> str:
        if service == "ce":
            return "https://ce.us-east-1.amazonaws.com/"
        if service == "s3":
            return f"https://s3.{region}.amazonaws.com/"
        if service == "iam":
            return "https://iam.amazonaws.com/"
        return f"https://{service}.{region}.amazonaws.com/"

    async def request(self, method: str, url: str, *, service: str, region: str, headers: Optional[dict] = None,
                      body: bytes = b"", op: str = "", ok: tuple = (200, 201, 204)) -> httpx.Response:
        attempt = 0
        while True:
            await self.budget.take()
            u = httpx.URL(url)
            hdr = sigv4(method, u, headers or {}, body, self.creds, region, service, sign_body=(service == "s3"))
            req = self._http.build_request(method, u, headers=hdr, content=body)
            try:
                resp = await self._http.send(req)
            except httpx.TimeoutException:
                err = CloudError("aws", None, "Timeout", f"no answer from {u.host} within the timeout", operation=op)
                retry = True
            except httpx.TransportError as e:
                err = CloudError("aws", None, "NetworkError", f"cannot reach {u.host}: {e.__class__.__name__}: {e}"[:300], operation=op)
                retry = True
            else:
                if resp.status_code in ok:
                    return resp
                code, msg = self._error(resp)
                throttled = resp.status_code == 429 or code in THROTTLE_CODES
                err = CloudError("aws", resp.status_code, code, msg, operation=op, throttled=throttled,
                                 permission=code in PERM_CODES or resp.status_code == 403 and code not in AUTH_CODES,
                                 auth=code in AUTH_CODES or resp.status_code == 401)
                retry = throttled or resp.status_code >= 500
                if retry and attempt < self.max_attempts:
                    ra = resp.headers.get("retry-after")
                    attempt += 1
                    if await self.budget.backoff(attempt, float(ra) if ra and ra.replace(".", "", 1).isdigit() else None, throttled=throttled):
                        continue
                raise err
            if retry and attempt < self.max_attempts:
                attempt += 1
                if await self.budget.backoff(attempt, None, throttled=False):
                    continue
            raise err

    @staticmethod
    def _error(resp: httpx.Response) -> tuple[str, str]:
        text = resp.text or ""
        ctype = resp.headers.get("content-type", "")
        if "json" in ctype or text.lstrip().startswith("{"):
            try:
                j = resp.json()
                code = j.get("__type") or j.get("code") or j.get("Code") or resp.headers.get("x-amzn-errortype") or "Error"
                code = str(code).split("#")[-1].split(":")[0]
                return code, str(j.get("message") or j.get("Message") or text[:300])
            except ValueError:
                pass
        if text.lstrip().startswith("<"):
            try:
                root = _strip_ns(ET.fromstring(text))
                code = xt(root, ".//Code") or "Error"
                return code, xt(root, ".//Message") or text[:300]
            except ET.ParseError:
                pass
        return resp.headers.get("x-amzn-errortype", "Error").split(":")[0], text[:300] or resp.reason_phrase

    async def query(self, service: str, region: str, params: dict, op: str) -> ET.Element:
        """Query API: form-encoded POST, XML answer (namespaces stripped)."""
        body = urlencode(sorted(params.items())).encode()
        resp = await self.request("POST", self.endpoint(service, region), service=service, region=region,
                                  headers={"content-type": "application/x-www-form-urlencoded; charset=utf-8"}, body=body, op=op)
        return parse_xml(resp.text)

    async def json11(self, service: str, region: str, target: str, body: dict, op: str) -> dict:
        resp = await self.request("POST", self.endpoint(service, region), service=service, region=region,
                                  headers={"content-type": "application/x-amz-json-1.1", "x-amz-target": target},
                                  body=json.dumps(body).encode(), op=op)
        return resp.json() if resp.content else {}

    async def rest(self, method: str, service: str, region: str, path: str, *, body: Optional[dict] = None, op: str = "",
                   ok: tuple = (200, 201, 204)) -> Any:
        url = self.endpoint(service, region).rstrip("/") + path
        content = json.dumps(body).encode() if body is not None else b""
        resp = await self.request(method, url, service=service, region=region,
                                  headers={"content-type": "application/json"} if body is not None else {}, body=content, op=op, ok=ok)
        if not resp.content:
            return {}
        try:
            return resp.json()
        except ValueError:
            return resp.text

    # ── STS ───────────────────────────────────────────────────────────────────
    async def get_caller_identity(self, region: str = "us-east-1") -> dict:
        """GetCallerIdentity (https://docs.aws.amazon.com/STS/latest/APIReference/API_GetCallerIdentity.html):
        Action=GetCallerIdentity&Version=2011-06-15 → Arn, UserId, Account."""
        root = await self.query("sts", region, {"Action": "GetCallerIdentity", "Version": "2011-06-15"}, "GetCallerIdentity")
        r = root.find("GetCallerIdentityResult")
        return {"arn": xt(r, "Arn"), "user_id": xt(r, "UserId"), "account": xt(r, "Account")}

    async def assume_role(self, role_arn: str, external_id: Optional[str], region: str = "us-east-1",
                          session_name: str = "GuardLynx", duration: int = 3600) -> AwsCredentials:
        """AssumeRole (STS API reference, Action=AssumeRole&Version=2011-06-15 with RoleArn, RoleSessionName,
        ExternalId, DurationSeconds → AssumeRoleResult/Credentials AccessKeyId, SecretAccessKey, SessionToken,
        Expiration). Field names from the STS API reference; the page was not fetched in this session."""
        p = {"Action": "AssumeRole", "Version": "2011-06-15", "RoleArn": role_arn, "RoleSessionName": session_name,
             "DurationSeconds": str(duration)}
        if external_id:
            p["ExternalId"] = external_id
        root = await self.query("sts", region, p, "AssumeRole")
        c = root.find("AssumeRoleResult/Credentials")
        if c is None:
            raise CloudError("aws", None, "AssumeRole", "no credentials in the AssumeRole answer")
        return AwsCredentials(xt(c, "AccessKeyId") or "", xt(c, "SecretAccessKey") or "", xt(c, "SessionToken"))

    # ── EC2 ───────────────────────────────────────────────────────────────────
    async def describe_instances(self, region: str, max_pages: int = 10) -> list[dict]:
        """DescribeInstances (https://docs.aws.amazon.com/goto/WebAPI/ec2-2016-11-15/DescribeInstances): reservationSet/
        item/instancesSet/item → instanceId, instanceType, instanceState/name, placement/availabilityZone, privateIpAddress,
        ipAddress, launchTime, tagSet; nextToken paging (MaxResults 1000)."""
        out, token = [], None
        for _ in range(max_pages):
            root = await self.query("ec2", region, ec2_params("DescribeInstances", MaxResults="1000", NextToken=token), "DescribeInstances")
            for res in xlist(root, "reservationSet/item"):
                for it in xlist(res, "instancesSet/item"):
                    out.append({"id": xt(it, "instanceId"), "type": xt(it, "instanceType"), "state": xt(it, "instanceState/name"),
                                "az": xt(it, "placement/availabilityZone"), "private_ip": xt(it, "privateIpAddress"),
                                "public_ip": xt(it, "ipAddress"), "launch_time": xt(it, "launchTime"), "tags": xtags(it),
                                "vpc": xt(it, "vpcId"), "subnet": xt(it, "subnetId"), "image": xt(it, "imageId"),
                                "sgs": [xt(g, "groupId") for g in xlist(it, "groupSet/item")]})
            token = xt(root, "nextToken")
            if not token:
                break
        return out

    async def describe_security_groups(self, region: str, max_pages: int = 10) -> list[dict]:
        """DescribeSecurityGroups (EC2 API reference, same Query form): securityGroupInfo/item → groupId, groupName,
        vpcId, ipPermissions/item {ipProtocol, fromPort, toPort, ipRanges/item/cidrIp, ipv6Ranges/item/cidrIpv6}.
        Element names from the API reference; the page was not fetched in this session."""
        out, token = [], None
        for _ in range(max_pages):
            root = await self.query("ec2", region, ec2_params("DescribeSecurityGroups", MaxResults="1000", NextToken=token), "DescribeSecurityGroups")
            for g in xlist(root, "securityGroupInfo/item"):
                perms = []
                for p in xlist(g, "ipPermissions/item"):
                    perms.append({"protocol": xt(p, "ipProtocol"), "from": xt(p, "fromPort"), "to": xt(p, "toPort"),
                                  "cidrs": [xt(r, "cidrIp") for r in xlist(p, "ipRanges/item")] + [xt(r, "cidrIpv6") for r in xlist(p, "ipv6Ranges/item")]})
                out.append({"id": xt(g, "groupId"), "name": xt(g, "groupName"), "vpc": xt(g, "vpcId"), "ingress": perms,
                            "tags": xtags(g)})
            token = xt(root, "nextToken")
            if not token:
                break
        return out

    # ── RDS ───────────────────────────────────────────────────────────────────
    async def describe_db_instances(self, region: str, max_pages: int = 10) -> list[dict]:
        """DescribeDBInstances (https://docs.aws.amazon.com/goto/WebAPI/rds/DescribeDBInstances): Action=DescribeDBInstances
        &Version=2014-10-31, MaxRecords 100, Marker paging → DescribeDBInstancesResult/DBInstances/DBInstance with
        DBInstanceIdentifier, DBInstanceArn, Engine, DBInstanceClass, DBInstanceStatus, AllocatedStorage, AvailabilityZone,
        Endpoint/Address+Port, PubliclyAccessible, TagList/Tag."""
        out, marker = [], None
        for _ in range(max_pages):
            p = {"Action": "DescribeDBInstances", "Version": "2014-10-31", "MaxRecords": "100"}
            if marker:
                p["Marker"] = marker
            root = await self.query("rds", region, p, "DescribeDBInstances")
            r = root.find("DescribeDBInstancesResult")
            for d in xlist(r, "DBInstances/DBInstance"):
                out.append({"id": xt(d, "DBInstanceIdentifier"), "arn": xt(d, "DBInstanceArn"), "engine": xt(d, "Engine"),
                            "class": xt(d, "DBInstanceClass"), "status": xt(d, "DBInstanceStatus"),
                            "storage_gb": xt(d, "AllocatedStorage"), "az": xt(d, "AvailabilityZone"),
                            "endpoint": xt(d, "Endpoint/Address"), "port": xt(d, "Endpoint/Port"),
                            "public": (xt(d, "PubliclyAccessible") or "").lower() == "true", "tags": xtags(d, "TagList/Tag")})
            marker = xt(r, "Marker")
            if not marker:
                break
        return out

    # ── ELBv2 ─────────────────────────────────────────────────────────────────
    async def describe_load_balancers(self, region: str, max_pages: int = 10) -> list[dict]:
        """DescribeLoadBalancers (ELBv2 API reference, Version=2015-12-01): DescribeLoadBalancersResult/LoadBalancers/member
        → LoadBalancerArn, LoadBalancerName, DNSName, Type, Scheme, State/Code, VpcId; NextMarker paging. Element names
        from the API reference (DescribeTargetHealth of the same family verified at
        https://docs.aws.amazon.com/elasticloadbalancing/latest/APIReference/API_DescribeTargetHealth.md)."""
        out, marker = [], None
        for _ in range(max_pages):
            p = {"Action": "DescribeLoadBalancers", "Version": "2015-12-01", "PageSize": "400"}
            if marker:
                p["Marker"] = marker
            root = await self.query("elasticloadbalancing", region, p, "DescribeLoadBalancers")
            r = root.find("DescribeLoadBalancersResult")
            for lb in xlist(r, "LoadBalancers/member"):
                out.append({"arn": xt(lb, "LoadBalancerArn"), "name": xt(lb, "LoadBalancerName"), "dns": xt(lb, "DNSName"),
                            "type": xt(lb, "Type"), "scheme": xt(lb, "Scheme"), "state": xt(lb, "State/Code"), "vpc": xt(lb, "VpcId")})
            marker = xt(r, "NextMarker")
            if not marker:
                break
        return out

    async def describe_target_groups(self, region: str, lb_arn: str) -> list[dict]:
        root = await self.query("elasticloadbalancing", region, {"Action": "DescribeTargetGroups", "Version": "2015-12-01",
                                                                 "LoadBalancerArn": lb_arn}, "DescribeTargetGroups")
        r = root.find("DescribeTargetGroupsResult")
        return [{"arn": xt(t, "TargetGroupArn"), "name": xt(t, "TargetGroupName")} for t in xlist(r, "TargetGroups/member")]

    async def describe_target_health(self, region: str, tg_arn: str) -> list[dict]:
        """DescribeTargetHealth (verified): TargetHealthDescriptions/member → Target/Id, Target/Port, TargetHealth/State."""
        root = await self.query("elasticloadbalancing", region, {"Action": "DescribeTargetHealth", "Version": "2015-12-01",
                                                                 "TargetGroupArn": tg_arn}, "DescribeTargetHealth")
        r = root.find("DescribeTargetHealthResult")
        return [{"id": xt(m, "Target/Id"), "port": xt(m, "Target/Port"), "state": xt(m, "TargetHealth/State"),
                 "reason": xt(m, "TargetHealth/Reason")} for m in xlist(r, "TargetHealthDescriptions/member")]

    # ── S3 ────────────────────────────────────────────────────────────────────
    async def list_buckets(self, region: str = "us-east-1") -> list[dict]:
        """ListBuckets (https://docs.aws.amazon.com/AmazonS3/latest/API/API_ListBuckets.html): GET /?max-buckets=1000
        [&continuation-token] → ListAllMyBucketsResult/Buckets/Bucket Name, CreationDate, BucketRegion."""
        out, token = [], None
        for _ in range(10):
            q = {"max-buckets": "1000"}
            if token:
                q["continuation-token"] = token
            url = self.endpoint("s3", region) + "?" + urlencode(q)
            resp = await self.request("GET", url, service="s3", region=region, op="ListBuckets")
            root = parse_xml(resp.text)
            for b in xlist(root, "Buckets/Bucket"):
                out.append({"name": xt(b, "Name"), "created": xt(b, "CreationDate"), "region": xt(b, "BucketRegion") or region})
            token = xt(root, "ContinuationToken")
            if not token:
                break
        return out

    async def bucket_public(self, name: str, region: str) -> Optional[bool]:
        """GET /?policyStatus (GetBucketPolicyStatus: PolicyStatus/IsPublic) then GET /?acl (AllUsers / AuthenticatedUsers
        grantee URI). None when both calls are refused (no permission). Element names from the S3 API reference."""
        public = None
        host = f"https://{name}.s3.{region}.amazonaws.com/"
        try:
            resp = await self.request("GET", host + "?policyStatus", service="s3", region=region, op=f"GetBucketPolicyStatus {name}")
            public = (xt(parse_xml(resp.text), "IsPublic") or "").lower() == "true"
        except CloudError as e:
            if e.code != "NoSuchBucketPolicy":
                if e.permission or e.auth:
                    return None
                if e.status not in (404,):
                    raise
            public = False
        try:
            resp = await self.request("GET", host + "?acl", service="s3", region=region, op=f"GetBucketAcl {name}")
            for g in xlist(parse_xml(resp.text), "AccessControlList/Grant"):
                uri = xt(g, "Grantee/URI") or ""
                if uri.endswith("/global/AllUsers") or uri.endswith("/global/AuthenticatedUsers"):
                    public = True
        except CloudError as e:
            if not (e.permission or e.auth):
                raise
        return public

    # ── Lambda ────────────────────────────────────────────────────────────────
    async def list_functions(self, region: str, max_pages: int = 10) -> list[dict]:
        """ListFunctions (https://docs.aws.amazon.com/goto/WebAPI/lambda/ListFunctions): GET /2015-03-31/functions?MaxItems=50
        [&Marker] → Functions[] FunctionName, FunctionArn, Runtime, MemorySize, Timeout, LastModified; NextMarker."""
        out, marker = [], None
        for _ in range(max_pages):
            path = "/2015-03-31/functions?MaxItems=50" + (f"&Marker={quote(marker, safe='')}" if marker else "")
            j = await self.rest("GET", "lambda", region, path, op="ListFunctions")
            for f in j.get("Functions") or []:
                out.append({"name": f.get("FunctionName"), "arn": f.get("FunctionArn"), "runtime": f.get("Runtime"),
                            "memory_mb": f.get("MemorySize"), "timeout_s": f.get("Timeout"), "modified": f.get("LastModified")})
            marker = j.get("NextMarker")
            if not marker:
                break
        return out

    # ── CloudWatch ────────────────────────────────────────────────────────────
    async def get_metric_data(self, region: str, queries: list[dict], start: datetime, end: datetime, max_pages: int = 5) -> dict[str, list[tuple[datetime, float]]]:
        """GetMetricData (https://docs.aws.amazon.com/goto/WebAPI/monitoring/GetMetricData), Query form of the same
        parameters: MetricDataQueries.member.N.{Id, MetricStat.Metric.{Namespace, MetricName, Dimensions.member.M.{Name,
        Value}}, MetricStat.Period, MetricStat.Stat}, StartTime, EndTime, ScanBy=TimestampAscending, NextToken →
        GetMetricDataResult/MetricDataResults/member {Id, Timestamps/member, Values/member}. Up to 500 queries per call."""
        out: dict[str, list[tuple[datetime, float]]] = {}
        for i in range(0, len(queries), 500):
            chunk = queries[i:i + 500]
            token = None
            for _ in range(max_pages):
                p = {"Action": "GetMetricData", "Version": "2010-08-01", "StartTime": start.strftime("%Y-%m-%dT%H:%M:%SZ"),
                     "EndTime": end.strftime("%Y-%m-%dT%H:%M:%SZ"), "ScanBy": "TimestampAscending"}
                flatten("MetricDataQueries", chunk, p)
                if token:
                    p["NextToken"] = token
                root = await self.query("monitoring", region, p, "GetMetricData")
                r = root.find("GetMetricDataResult")
                for m in xlist(r, "MetricDataResults/member"):
                    mid = xt(m, "Id") or ""
                    ts = [parse_ts(t.text) for t in xlist(m, "Timestamps/member")]
                    vs = [float(v.text) for v in xlist(m, "Values/member")]
                    out.setdefault(mid, []).extend([(t, v) for t, v in zip(ts, vs) if t is not None])
                token = xt(r, "NextToken")
                if not token:
                    break
        return out

    # ── CloudTrail ────────────────────────────────────────────────────────────
    async def lookup_events(self, region: str, start: datetime, end: datetime, max_pages: int = 10) -> tuple[list[dict], bool]:
        """LookupEvents (https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_LookupEvents.html): JSON 1.1,
        X-Amz-Target com.amazonaws.cloudtrail.v20131101.CloudTrail_20131101.LookupEvents, {StartTime, EndTime, MaxResults 50,
        NextToken} → Events[] (most recent first) EventId, EventName, EventSource, EventTime, Username, CloudTrailEvent (JSON
        string), Resources; 2 requests/s per account and region. Returns (events, complete)."""
        out, token = [], None
        for _ in range(max_pages):
            body = {"StartTime": start.timestamp(), "EndTime": end.timestamp(), "MaxResults": 50}
            if token:
                body["NextToken"] = token
            j = await self.json11("cloudtrail", region, "com.amazonaws.cloudtrail.v20131101.CloudTrail_20131101.LookupEvents", body, "LookupEvents")
            out.extend(j.get("Events") or [])
            token = j.get("NextToken")
            if not token:
                return out, True
        return out, False

    # ── GuardDuty / Security Hub ──────────────────────────────────────────────
    async def guardduty_findings(self, region: str, since: datetime, max_pages: int = 4) -> tuple[list[dict], Optional[str]]:
        """ListDetectors (GET /detector → detectorIds) then ListFindings
        (https://docs.aws.amazon.com/guardduty/latest/APIReference/API_ListFindings.html: POST /detector/{id}/findings
        {findingCriteria.criterion {"updatedAt": {"gte": epoch ms}, "service.archived": {"eq": ["false"]}}, maxResults 50,
        sortCriteria}) then GetFindings (POST /detector/{id}/findings/get {findingIds}; fields per
        https://docs.aws.amazon.com/cli/latest/reference/guardduty/get-findings.html). Returns (findings, note)."""
        j = await self.rest("GET", "guardduty", region, "/detector", op="ListDetectors")
        ids = j.get("detectorIds") or []
        if not ids:
            return [], f"GuardDuty is not enabled in {region}"
        out = []
        for det in ids:
            token = None
            for _ in range(max_pages):
                body = {"findingCriteria": {"criterion": {"updatedAt": {"gte": int(since.timestamp() * 1000)},
                                                           "service.archived": {"eq": ["false"]}}},
                        "maxResults": 50, "sortCriteria": {"attributeName": "updatedAt", "orderBy": "DESC"}}
                if token:
                    body["nextToken"] = token
                r = await self.rest("POST", "guardduty", region, f"/detector/{det}/findings", body=body, op="ListFindings")
                fids = r.get("findingIds") or []
                if fids:
                    g = await self.rest("POST", "guardduty", region, f"/detector/{det}/findings/get", body={"findingIds": fids}, op="GetFindings")
                    out.extend(g.get("findings") or [])
                token = r.get("nextToken")
                if not token:
                    break
        return out, None

    async def securityhub_findings(self, region: str, since: datetime, max_pages: int = 4) -> tuple[list[dict], Optional[str]]:
        """GetFindings (Security Hub API reference: POST /findings {Filters {RecordState [{Comparison EQUALS, Value ACTIVE}],
        UpdatedAt [{Start, End}]}, MaxResults 100, NextToken} → Findings[] Id, Title, Description, Severity.Label,
        Resources[].Id/Type/Region, Workflow.Status, RecordState, FirstObservedAt, LastObservedAt, UpdatedAt, ProductName,
        Types). Filter names verified at https://docs.aws.amazon.com/powershell/latest/reference/items/Get-SHUBFinding.html;
        InvalidAccessException = Security Hub not enabled in the region."""
        out, token = [], None
        try:
            for _ in range(max_pages):
                body = {"Filters": {"RecordState": [{"Comparison": "EQUALS", "Value": "ACTIVE"}],
                                    "UpdatedAt": [{"Start": since.strftime("%Y-%m-%dT%H:%M:%SZ"), "End": now().strftime("%Y-%m-%dT%H:%M:%SZ")}]},
                        "MaxResults": 100, "SortCriteria": [{"Field": "UpdatedAt", "SortOrder": "desc"}]}
                if token:
                    body["NextToken"] = token
                r = await self.rest("POST", "securityhub", region, "/findings", body=body, op="GetFindings")
                out.extend(r.get("Findings") or [])
                token = r.get("NextToken")
                if not token:
                    break
        except CloudError as e:
            if e.code in ("InvalidAccessException",) or (e.status == 404):
                return out, f"Security Hub is not enabled in {region}"
            raise
        return out, None

    # ── IAM / SQS / ElastiCache / EKS / CloudWatch Logs / RDS logs ───────────
    async def list_access_keys(self, max_users: int = 200) -> list[dict]:
        """IAM ListUsers (Version 2010-05-08, Marker paging) then ListAccessKeys per user → {user, key_id, status, created}.
        Element names from the IAM API reference (not fetched in this build)."""
        out, marker, n = [], None, 0
        for _ in range(5):
            p = {"Action": "ListUsers", "Version": "2010-05-08", "MaxItems": "100"}
            if marker:
                p["Marker"] = marker
            root = await self.query("iam", "us-east-1", p, "ListUsers")
            r = root.find("ListUsersResult")
            for u in xlist(r, "Users/member"):
                name = xt(u, "UserName")
                n += 1
                if n > max_users:
                    break
                kr = await self.query("iam", "us-east-1", {"Action": "ListAccessKeys", "Version": "2010-05-08", "UserName": name}, "ListAccessKeys")
                for k in xlist(kr.find("ListAccessKeysResult"), "AccessKeyMetadata/member"):
                    out.append({"user": name, "key_id": xt(k, "AccessKeyId"), "status": xt(k, "Status"), "created": xt(k, "CreateDate")})
            marker = xt(r, "Marker") if (xt(r, "IsTruncated") or "").lower() == "true" else None
            if not marker:
                break
        return out

    async def list_queues(self, region: str) -> list[dict]:
        """SQS ListQueues (Query, Version 2012-11-05) + GetQueueAttributes (ApproximateNumberOfMessages, RedrivePolicy, QueueArn)."""
        root = await self.query("sqs", region, {"Action": "ListQueues", "Version": "2012-11-05", "MaxResults": "1000"}, "ListQueues")
        out = []
        for u in xlist(root.find("ListQueuesResult"), "QueueUrl")[:100]:
            url = u.text
            ar = await self.query("sqs", region, {"Action": "GetQueueAttributes", "Version": "2012-11-05", "QueueUrl": url, "AttributeName.1": "All"}, "GetQueueAttributes")
            attrs = {xt(a, "Name"): xt(a, "Value") for a in xlist(ar.find("GetQueueAttributesResult"), "Attribute")}
            out.append({"url": url, "name": url.rsplit("/", 1)[-1], "arn": attrs.get("QueueArn"), "depth": int(attrs.get("ApproximateNumberOfMessages") or 0),
                        "dlq": bool(attrs.get("RedrivePolicy")), "attrs": attrs})
        return out

    async def describe_cache_clusters(self, region: str) -> list[dict]:
        """ElastiCache DescribeCacheClusters (Version 2015-02-02): CacheClusters/CacheCluster {CacheClusterId, Engine, EngineVersion, CacheNodeType, CacheClusterStatus, NumCacheNodes}."""
        root = await self.query("elasticache", region, {"Action": "DescribeCacheClusters", "Version": "2015-02-02", "MaxRecords": "100"}, "DescribeCacheClusters")
        return [{"id": xt(c, "CacheClusterId"), "engine": xt(c, "Engine"), "version": xt(c, "EngineVersion"), "node_type": xt(c, "CacheNodeType"), "status": xt(c, "CacheClusterStatus"),
                 "nodes": xt(c, "NumCacheNodes"), "arn": xt(c, "ARN")} for c in xlist(root.find("DescribeCacheClustersResult"), "CacheClusters/CacheCluster")]

    async def list_eks(self, region: str) -> list[dict]:
        """EKS ListClusters (GET /clusters) + DescribeCluster (GET /clusters/{name}) → name, version, status, arn, endpoint."""
        j = await self.rest("GET", "eks", region, "/clusters?maxResults=100", op="ListClusters")
        out = []
        for name in (j.get("clusters") or [])[:50]:
            d = (await self.rest("GET", "eks", region, f"/clusters/{quote(name, safe='')}", op="DescribeCluster")).get("cluster") or {}
            out.append({"name": name, "arn": d.get("arn"), "version": d.get("version"), "status": d.get("status"), "endpoint": d.get("endpoint"), "tags": d.get("tags") or {}})
        return out

    async def filter_log_events(self, region: str, group: str, start: datetime, end: datetime, pattern: Optional[str] = None, max_pages: int = 5) -> list[dict]:
        """CloudWatch Logs FilterLogEvents (JSON 1.1, X-Amz-Target Logs_20140328.FilterLogEvents: {logGroupName, startTime ms, endTime ms,
        filterPattern, limit 10000, nextToken} → events[] {timestamp, message, logStreamName}). Used for VPC Flow Logs delivered to CloudWatch Logs."""
        out, token = [], None
        for _ in range(max_pages):
            body = {"logGroupName": group, "startTime": int(start.timestamp() * 1000), "endTime": int(end.timestamp() * 1000), "limit": 10000}
            if pattern:
                body["filterPattern"] = pattern
            if token:
                body["nextToken"] = token
            j = await self.json11("logs", region, "Logs_20140328.FilterLogEvents", body, "FilterLogEvents")
            out.extend(j.get("events") or [])
            token = j.get("nextToken")
            if not token:
                break
        return out

    async def rds_log_files(self, region: str, db_id: str) -> list[dict]:
        """RDS DescribeDBLogFiles (Version 2014-10-31): DescribeDBLogFilesResult/DescribeDBLogFiles/DescribeDBLogFilesDetails {LogFileName, LastWritten, Size}."""
        root = await self.query("rds", region, {"Action": "DescribeDBLogFiles", "Version": "2014-10-31", "DBInstanceIdentifier": db_id, "MaxRecords": "100"}, "DescribeDBLogFiles")
        return [{"name": xt(f, "LogFileName"), "written": xt(f, "LastWritten"), "size": xt(f, "Size")} for f in xlist(root.find("DescribeDBLogFilesResult"), "DescribeDBLogFiles/DescribeDBLogFilesDetails")]

    async def rds_log_tail(self, region: str, db_id: str, name: str, lines: int = 500) -> str:
        """RDS DownloadDBLogFilePortion (Version 2014-10-31, NumberOfLines, Marker "0" = from the end): DownloadDBLogFilePortionResult/LogFileData."""
        root = await self.query("rds", region, {"Action": "DownloadDBLogFilePortion", "Version": "2014-10-31", "DBInstanceIdentifier": db_id, "LogFileName": name,
                                               "NumberOfLines": str(lines)}, "DownloadDBLogFilePortion")
        return xt(root.find("DownloadDBLogFilePortionResult"), "LogFileData") or ""

    # ── Cost Explorer ─────────────────────────────────────────────────────────
    async def cost_and_usage(self, start: date, end: date) -> list[dict]:
        """GetCostAndUsage (https://docs.aws.amazon.com/boto3/latest/reference/services/ce/client/get_cost_and_usage.html):
        JSON 1.1 X-Amz-Target AWSInsightsIndexService.GetCostAndUsage at ce.us-east-1.amazonaws.com, {TimePeriod {Start,
        End (exclusive)}, Granularity DAILY, Metrics [UnblendedCost], GroupBy [{Type DIMENSION, Key SERVICE}]} →
        ResultsByTime[] {TimePeriod, Groups[] {Keys, Metrics.UnblendedCost {Amount, Unit}}, Estimated}."""
        out, token = [], None
        for _ in range(10):
            body = {"TimePeriod": {"Start": start.isoformat(), "End": end.isoformat()}, "Granularity": "DAILY",
                    "Metrics": ["UnblendedCost"], "GroupBy": [{"Type": "DIMENSION", "Key": "SERVICE"}]}
            if token:
                body["NextPageToken"] = token
            j = await self.json11("ce", "us-east-1", "AWSInsightsIndexService.GetCostAndUsage", body, "GetCostAndUsage")
            out.extend(j.get("ResultsByTime") or [])
            token = j.get("NextPageToken")
            if not token:
                break
        return out


# ── collection ───────────────────────────────────────────────────────────────
INSTANCE_METRICS = [("CPUUtilization", "cpu_percent", "Average", "%"), ("NetworkIn", "net_in_bytes", "Sum", "bytes"),
                    ("NetworkOut", "net_out_bytes", "Sum", "bytes"), ("DiskReadBytes", "disk_read_bytes", "Sum", "bytes"),
                    ("DiskWriteBytes", "disk_write_bytes", "Sum", "bytes"), ("StatusCheckFailed", "status_check_failed", "Maximum", "")]
RDS_METRICS = [("CPUUtilization", "db_cpu_percent", "Average", "%"), ("DatabaseConnections", "db_connections", "Average", ""),
               ("FreeStorageSpace", "db_free_storage_bytes", "Minimum", "bytes"), ("ReadIOPS", "db_read_iops", "Average", ""),
               ("WriteIOPS", "db_write_iops", "Average", "")]
LB_METRICS = [("RequestCount", "lb_requests", "Sum", ""), ("HTTPCode_ELB_5XX_Count", "lb_5xx", "Sum", ""),
              ("TargetResponseTime", "lb_latency_ms", "Average", "ms"), ("UnHealthyHostCount", "lb_unhealthy_hosts", "Maximum", "")]
LAMBDA_METRICS = [("Invocations", "function_invocations", "Sum", ""), ("Errors", "function_errors", "Sum", ""),
                  ("Duration", "function_duration_ms", "Average", "ms")]
IAM_EVENT_RE = re.compile(r"^(Create|Delete|Update|Put|Attach|Detach|Add|Remove|Deactivate|Change|Set|Tag|Untag)(User|Group|Role|Policy|AccessKey|LoginProfile|"
                          r"RolePolicy|UserPolicy|GroupPolicy|PolicyVersion|.*Permission.*|SAMLProvider|OpenIDConnectProvider|MFADevice|VirtualMFADevice|ServerCertificate)")
SG_EVENT_RE = re.compile(r"^(AuthorizeSecurityGroup|RevokeSecurityGroup|CreateSecurityGroup|DeleteSecurityGroup|ModifySecurityGroup|CreateNetworkAcl|ReplaceNetworkAcl)")


def _lb_dim(arn: str) -> Optional[str]:
    """CloudWatch's LoadBalancer dimension: 'app/name/id' / 'net/name/id' — the ARN suffix after 'loadbalancer/'."""
    m = re.search(r"loadbalancer/(.+)$", arn or "")
    return m.group(1) if m else None


def classify_event(ev: dict) -> tuple[str, int, str, Optional[bool], Optional[str]]:
    """(category, severity, outcome, mfa, source_ip) for a CloudTrail event (its CloudTrailEvent JSON)."""
    try:
        d = json.loads(ev.get("CloudTrailEvent") or "{}")
    except ValueError:
        d = {}
    name = ev.get("EventName") or d.get("eventName") or ""
    src = ev.get("EventSource") or d.get("eventSource") or ""
    ip = d.get("sourceIPAddress")
    err = d.get("errorCode") or d.get("errorMessage")
    outcome = "failure" if err else "success"
    mfa = None
    cat, sev = "other", 1
    if name == "ConsoleLogin":
        cat = "login"
        resp = d.get("responseElements") or {}
        if str(resp.get("ConsoleLogin", "")).lower() == "failure":
            outcome = "failure"
        add = d.get("additionalEventData") or {}
        mfa = str(add.get("MFAUsed", "")).lower() == "yes" if add.get("MFAUsed") is not None else None
        root = (d.get("userIdentity") or {}).get("type") == "Root"
        sev = 4 if root or mfa is False else (3 if outcome == "failure" else 2)
    elif src.startswith("iam.") or src.startswith("sts.") and name == "AssumeRole":
        if IAM_EVENT_RE.match(name):
            cat, sev = "iam", 3
        elif name == "AssumeRole":
            cat, sev = "iam", 1
    elif SG_EVENT_RE.match(name):
        cat, sev = "network", 3
    elif src.startswith("s3.") and name in ("PutBucketPolicy", "PutBucketAcl", "DeleteBucketPolicy", "PutBucketPublicAccessBlock", "DeleteBucketPublicAccessBlock"):
        cat, sev = "storage", 3
    elif src.startswith("ec2.") and name in ("TerminateInstances", "StopInstances", "RunInstances", "RebootInstances"):
        cat, sev = "compute", 2
    elif src.startswith("cloudtrail.") and name in ("StopLogging", "DeleteTrail", "UpdateTrail"):
        cat, sev = "iam", 4
    return cat, sev, outcome, mfa, ip


def _actor(ev: dict, d: dict) -> Optional[str]:
    ui = d.get("userIdentity") or {}
    return ev.get("Username") or ui.get("userName") or ui.get("arn") or ui.get("type")


FLOW_FIELDS = ["version", "account-id", "interface-id", "srcaddr", "dstaddr", "srcport", "dstport", "protocol", "packets", "bytes", "start", "end", "action", "log-status"]


def parse_flow_line(msg: str, group: Optional[str] = None) -> Optional[Flow]:
    """VPC Flow Log default format: version account-id interface-id srcaddr dstaddr srcport dstport protocol packets bytes start end action log-status."""
    parts = (msg or "").split()
    if len(parts) < 14 or parts[12] not in ("ACCEPT", "REJECT"):
        return None
    try:
        return Flow(datetime.fromtimestamp(int(parts[10]), tz=timezone.utc), parts[3], parts[4], int(parts[6]) if parts[6] != "-" else None,
                    {"6": "tcp", "17": "udp", "1": "icmp"}.get(parts[7], parts[7]), int(parts[9]) if parts[9] != "-" else 0, parts[12],
                    int(parts[8]) if parts[8] != "-" else None, int(parts[5]) if parts[5] != "-" else None, group, parts[2], "vpc_flow", {})
    except ValueError:
        return None


async def logs(client: AwsClient, acct, resource, *, q: Optional[str], level: str, hours: float, source: Optional[str], limit: int) -> dict:
    """RDS: DescribeDBLogFiles → DownloadDBLogFilePortion of the chosen file (default: the newest error/postgresql log);
    other resources: the CloudWatch Logs group named in config.log_groups[resource name] when present."""
    from cloudmon.collector import filter_lines
    a = resource.attributes or {}
    region = resource.region or "us-east-1"
    if resource.resource_type == "db":
        files = await client.rds_log_files(region, resource.name)
        names = [f["name"] for f in files]
        pick = source or next((n for n in sorted(names, reverse=True) if "error" in n or "postgresql" in n or "mysql" in n), names[-1] if names else None)
        if not pick:
            return {"lines": [], "sources": names, "note": "RDS lists no log files for this instance — enable log exports on the instance."}
        text = await client.rds_log_tail(region, resource.name, pick, min(limit * 4, 4000))
        lines = []
        for raw in text.splitlines():
            m = re.match(r"^(\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2})", raw)
            lvl = "error" if re.search(r"\b(ERROR|FATAL|PANIC)\b", raw) else "warning" if "WARNING" in raw else "info"
            lines.append({"at": (parse_ts(m.group(1).replace(" ", "T")).isoformat() if m and parse_ts(m.group(1).replace(" ", "T")) else None), "level": lvl, "message": raw, "source": pick})
        return {"lines": filter_lines(lines, q, level, limit), "sources": names, "note": None}
    groups = (acct.config or {}).get("log_groups") or {}
    group = source or groups.get(resource.name) or groups.get(resource.resource_id)
    if not group:
        return {"lines": [], "sources": list(groups.values()), "note": "no CloudWatch Logs group mapped for this resource — add config.log_groups {\"<name>\": \"<log group>\"} (e.g. the agent's log group) or ship the logs with the RADIS-Agent."}
    end = now()
    evs = await client.filter_log_events(region, group, end - timedelta(hours=hours), end, max_pages=2)
    lines = [{"at": datetime.fromtimestamp(e.get("timestamp", 0) / 1000, tz=timezone.utc).isoformat(), "level": "error" if re.search(r"\b(ERROR|FATAL|PANIC)\b", e.get("message") or "") else "warning" if "WARN" in (e.get("message") or "") else "info",
              "message": e.get("message") or "", "source": group} for e in evs]
    return {"lines": filter_lines(lines, q, level, limit), "sources": list(groups.values()) + [group], "note": None if evs else "no events in the window"}


async def collect(client: AwsClient, regions: list[str], account_number: Optional[str], state: dict, *,
                  events_since: datetime, events_until: datetime, metrics_since: datetime, cost_days: int = 7,
                  feeds: Optional[set] = None, flows_since: Optional[datetime] = None, flow_log_groups: Optional[dict] = None) -> Collected:
    """One AWS sync: inventory → metrics (CloudWatch batches) → CloudTrail → GuardDuty / Security Hub → Cost
    Explorer, bounded by the client's Budget (a BudgetExhausted stops the remaining feeds; what was collected
    is kept and `partial` is set). `feeds` limits the pass (tests / Test button)."""
    feeds = feeds or {"inventory", "metrics", "events", "findings", "cost"}
    c = Collected()
    end = now().replace(microsecond=0)
    end = end - timedelta(seconds=(end.minute * 60 + end.second) % PERIOD)
    try:
        for region in regions:
            if "inventory" not in feeds:
                break
            # instances
            instances = await client.describe_instances(region)
            queries = []
            for i in instances:
                c.resources.append(Resource("instance", i["id"], i["tags"].get("Name") or i["id"], region, i["state"], i["tags"],
                                            {"instance_type": i["type"], "az": i["az"], "private_ip": i["private_ip"], "public_ip": i["public_ip"],
                                             "launch_time": i["launch_time"], "vpc": i["vpc"], "subnet": i["subnet"], "security_groups": i["sgs"],
                                             "public": bool(i["public_ip"])}))
                if i["state"] == "running":
                    for raw, norm, stat, unit in INSTANCE_METRICS:
                        queries.append({"Id": f"q{len(queries)}", "MetricStat": {"Metric": {"Namespace": "AWS/EC2", "MetricName": raw,
                                        "Dimensions": [{"Name": "InstanceId", "Value": i["id"]}]}, "Period": PERIOD, "Stat": stat},
                                        "_r": ("instance", i["id"], norm, unit, raw)})
            # security groups
            for g in await client.describe_security_groups(region):
                open_ports = []
                for p in g["ingress"]:
                    if any(cidr_is_world(x) for x in p["cidrs"]):
                        lo = int(p["from"]) if p["from"] not in (None, "", "-1") else None
                        hi = int(p["to"]) if p["to"] not in (None, "", "-1") else None
                        if p["protocol"] in ("-1", "all") or lo is None:
                            open_ports += port_range_hits_sensitive(None, None)
                        elif p["protocol"] in ("tcp", "6"):
                            open_ports += port_range_hits_sensitive(lo, hi)
                open_ports = sorted(set(open_ports))
                c.resources.append(Resource("sg", g["id"], g["name"], region, "open-to-world" if open_ports else "ok", g["tags"],
                                            {"vpc": g["vpc"], "ingress": g["ingress"], "world_open_sensitive_ports": open_ports}))
            # databases
            for d in await client.describe_db_instances(region):
                c.resources.append(Resource("db", d["arn"] or d["id"], d["id"], region, d["status"], d["tags"],
                                            {"engine": d["engine"], "class": d["class"], "storage_gb": d["storage_gb"], "az": d["az"],
                                             "endpoint": d["endpoint"], "port": d["port"], "public": d["public"], "allocated_storage_bytes":
                                             float(d["storage_gb"]) * 1024 ** 3 if d["storage_gb"] else None}))
                for raw, norm, stat, unit in RDS_METRICS:
                    queries.append({"Id": f"q{len(queries)}", "MetricStat": {"Metric": {"Namespace": "AWS/RDS", "MetricName": raw,
                                    "Dimensions": [{"Name": "DBInstanceIdentifier", "Value": d["id"]}]}, "Period": PERIOD, "Stat": stat},
                                    "_r": ("db", d["arn"] or d["id"], norm, unit, raw)})
            # load balancers
            for lb in await client.describe_load_balancers(region):
                unhealthy, total = 0, 0
                try:
                    for tg in await client.describe_target_groups(region, lb["arn"]):
                        for t in await client.describe_target_health(region, tg["arn"]):
                            total += 1
                            if t["state"] not in ("healthy", "initial"):
                                unhealthy += 1
                except CloudError as e:
                    if not e.permission:
                        raise
                    c.notes.append(f"{region}: target health not readable ({e.code}) — add elasticloadbalancing:DescribeTargetHealth")
                c.resources.append(Resource("lb", lb["arn"], lb["name"], region, lb["state"], {},
                                            {"dns": lb["dns"], "type": lb["type"], "scheme": lb["scheme"], "vpc": lb["vpc"],
                                             "targets": total, "unhealthy_targets": unhealthy, "public": lb["scheme"] == "internet-facing"}))
                dim = _lb_dim(lb["arn"])
                ns = "AWS/ApplicationELB" if lb["type"] == "application" else "AWS/NetworkELB" if lb["type"] == "network" else "AWS/GatewayELB"
                for raw, norm, stat, unit in LB_METRICS:
                    if ns != "AWS/ApplicationELB" and raw in ("HTTPCode_ELB_5XX_Count", "TargetResponseTime", "RequestCount"):
                        continue        # NLB / GWLB have no HTTP metrics (CloudWatch metrics per LB type)
                    if dim:
                        queries.append({"Id": f"q{len(queries)}", "MetricStat": {"Metric": {"Namespace": ns, "MetricName": raw,
                                        "Dimensions": [{"Name": "LoadBalancer", "Value": dim}]}, "Period": PERIOD, "Stat": stat},
                                        "_r": ("lb", lb["arn"], norm, unit, raw)})
                c.metrics.append(Metric(end, "lb", lb["arn"], "lb_unhealthy_hosts", float(unhealthy), "", region, lb["name"],
                                        {"raw": "DescribeTargetHealth", "targets": total}))
            # functions
            for f in await client.list_functions(region):
                c.resources.append(Resource("function", f["arn"], f["name"], region, "active", {},
                                            {"runtime": f["runtime"], "memory_mb": f["memory_mb"], "timeout_s": f["timeout_s"], "modified": f["modified"]}))
                for raw, norm, stat, unit in LAMBDA_METRICS:
                    queries.append({"Id": f"q{len(queries)}", "MetricStat": {"Metric": {"Namespace": "AWS/Lambda", "MetricName": raw,
                                    "Dimensions": [{"Name": "FunctionName", "Value": f["name"]}]}, "Period": PERIOD, "Stat": stat},
                                    "_r": ("function", f["arn"], norm, unit, raw)})
            # queues / caches / EKS (each optional: a missing permission becomes a note)
            try:
                for qd in await client.list_queues(region):
                    c.resources.append(Resource("queue", qd["arn"] or qd["url"], qd["name"], region, "active", {}, {"url": qd["url"], "dead_letter_queue": qd["dlq"]}))
                    c.metrics.append(Metric(end, "queue", qd["arn"] or qd["url"], "queue_depth", float(qd["depth"]), "", region, qd["name"], {"raw": "ApproximateNumberOfMessages"}))
                    queries.append({"Id": f"q{len(queries)}", "MetricStat": {"Metric": {"Namespace": "AWS/SQS", "MetricName": "ApproximateAgeOfOldestMessage",
                                    "Dimensions": [{"Name": "QueueName", "Value": qd["name"]}]}, "Period": PERIOD, "Stat": "Maximum"}, "_r": ("queue", qd["arn"] or qd["url"], "queue_oldest_s", "s", "ApproximateAgeOfOldestMessage")})
            except CloudError as e:
                if not e.permission:
                    raise
                c.notes.append(f"{region}: SQS not readable ({e.code}) — add sqs:ListQueues/GetQueueAttributes")
            try:
                for cc in await client.describe_cache_clusters(region):
                    rid = cc["arn"] or cc["id"]
                    c.resources.append(Resource("cache", rid, cc["id"], region, (cc["status"] or "").lower(), {}, {"engine": cc["engine"], "version": cc["version"], "node_type": cc["node_type"], "nodes": cc["nodes"]}))
                    for raw, norm, stat, unit in (("CPUUtilization", "cache_cpu_percent", "Average", "%"), ("DatabaseMemoryUsagePercentage", "cache_mem_percent", "Average", "%"),
                                                  ("CurrConnections", "cache_connections", "Maximum", ""), ("Evictions", "cache_evictions", "Sum", ""), ("CacheHitRate", "cache_hit_percent", "Average", "%")):
                        queries.append({"Id": f"q{len(queries)}", "MetricStat": {"Metric": {"Namespace": "AWS/ElastiCache", "MetricName": raw, "Dimensions": [{"Name": "CacheClusterId", "Value": cc["id"]}]},
                                        "Period": PERIOD, "Stat": stat}, "_r": ("cache", rid, norm, unit, raw)})
            except CloudError as e:
                if not e.permission:
                    raise
                c.notes.append(f"{region}: ElastiCache not readable ({e.code}) — add elasticache:DescribeCacheClusters")
            try:
                for k in await client.list_eks(region):
                    c.resources.append(Resource("k8s", k["arn"] or k["name"], k["name"], region, (k["status"] or "").lower(), k["tags"], {"version": k["version"], "endpoint": k["endpoint"]}))
            except CloudError as e:
                if not e.permission:
                    raise
                c.notes.append(f"{region}: EKS not readable ({e.code}) — add eks:ListClusters/DescribeCluster")
            # metrics for this region
            if "metrics" in feeds and queries:
                meta = {q["Id"]: q.pop("_r") for q in queries}
                names = {r.resource_id: r.name for r in c.resources}
                data = await client.get_metric_data(region, queries, metrics_since, end)
                for qid, points in data.items():
                    rtype, rid, norm, unit, raw = meta[qid]
                    for ts, v in points:
                        if ts <= metrics_since:
                            continue
                        val = v * 1000.0 if norm == "lb_latency_ms" else v    # TargetResponseTime is seconds
                        c.metrics.append(Metric(ts, rtype, rid, norm, float(val), unit, region, names.get(rid), {"raw": raw}))
            else:
                for q in queries:
                    q.pop("_r", None)
        # buckets (global list; one region)
        if "inventory" in feeds:
            buckets = await client.list_buckets(regions[0] if regions else "us-east-1")
            checked = 0
            for b in buckets:
                public = None
                if checked < 40:               # bounded: 2 calls per bucket
                    try:
                        public = await client.bucket_public(b["name"], b["region"])
                    except CloudError as e:
                        if not e.permission:
                            raise
                    checked += 1
                c.resources.append(Resource("bucket", f"arn:aws:s3:::{b['name']}", b["name"], b["region"], "available", {},
                                            {"created": b["created"], "public": public}))
            if "metrics" in feeds and buckets:
                by_region: dict[str, list] = {}
                for b in buckets:
                    by_region.setdefault(b["region"], []).append(b)
                day_end = end.replace(hour=0, minute=0, second=0)
                for region, bs in by_region.items():
                    qs = []
                    for b in bs:
                        for raw, norm, st in (("BucketSizeBytes", "bucket_size_bytes", "StandardStorage"), ("NumberOfObjects", "bucket_objects", "AllStorageTypes")):
                            qs.append({"Id": f"b{len(qs)}", "MetricStat": {"Metric": {"Namespace": "AWS/S3", "MetricName": raw,
                                       "Dimensions": [{"Name": "BucketName", "Value": b["name"]}, {"Name": "StorageType", "Value": st}]},
                                       "Period": 86400, "Stat": "Average"}, "_r": (norm, b["name"], raw)})
                    meta = {q["Id"]: q.pop("_r") for q in qs}
                    data = await client.get_metric_data(region, qs, day_end - timedelta(days=2), day_end + timedelta(days=1))
                    for qid, points in data.items():
                        norm, name, raw = meta[qid]
                        if points:
                            ts, v = points[-1]
                            c.metrics.append(Metric(ts, "bucket", f"arn:aws:s3:::{name}", norm, float(v), "bytes" if norm == "bucket_size_bytes" else "",
                                                    region, name, {"raw": raw}))
        # IAM access keys (global)
        if "inventory" in feeds:
            try:
                for k in await client.list_access_keys():
                    created = parse_ts(k["created"])
                    age = (now() - created).days if created else None
                    c.resources.append(Resource("key", k["key_id"] or f"{k['user']}-key", f"{k['key_id'][:4]}…{k['key_id'][-2:]} ({k['user']})" if k["key_id"] else k["user"], None,
                                                (k["status"] or "Active").lower(), {}, {"user": k["user"], "created": k["created"], "age_days": age}))
            except CloudError as e:
                if not e.permission:
                    raise
                c.notes.append(f"IAM access keys not readable ({e.code}) — add iam:ListUsers/ListAccessKeys for the old-key finding")
        # VPC flow logs from CloudWatch Logs (config.flow_log_groups: {region: group})
        if "flows" in feeds:
            groups = flow_log_groups or {}
            if not groups:
                c.notes.append("flows: set config.flow_log_groups {\"<region>\": \"<CloudWatch Logs group of the VPC Flow Logs>\"} to build the Network flows tab")
            for region, group in groups.items():
                try:
                    for ev in await client.filter_log_events(region, group, flows_since or (events_until - timedelta(minutes=15)), events_until, max_pages=3):
                        fl = parse_flow_line(ev.get("message"), group)
                        if fl:
                            c.flows.append(fl)
                except CloudError as e:
                    if e.permission or e.code in ("ResourceNotFoundException",):
                        c.notes.append(f"{region}: flow log group {group} not readable ({e.code}) — add logs:FilterLogEvents and check the group name")
                    else:
                        raise
        # CloudTrail (per region)
        if "events" in feeds:
            complete_all = True
            for region in regions:
                evs, complete = await client.lookup_events(region, events_since, events_until)
                complete_all = complete_all and complete
                for ev in evs:
                    try:
                        d = json.loads(ev.get("CloudTrailEvent") or "{}")
                    except ValueError:
                        d = {}
                    cat, sev, outcome, mfa, ip = classify_event(ev)
                    res = ", ".join(f"{r.get('ResourceType', '')}:{r.get('ResourceName', '')}" for r in (ev.get("Resources") or [])[:3]) or None
                    c.events.append(Event(parse_ts(ev.get("EventTime")) or now(), ev.get("EventId"), _actor(ev, d), ev.get("EventName"),
                                          ev.get("EventSource"), res, d.get("awsRegion") or region, ip, outcome, mfa,
                                          {"category": cat, "severity": sev, "userIdentity": d.get("userIdentity"), "errorCode": d.get("errorCode"),
                                           "errorMessage": d.get("errorMessage"), "userAgent": d.get("userAgent"), "readOnly": ev.get("ReadOnly"),
                                           "requestParameters": d.get("requestParameters")}))
            state["events_complete"] = complete_all
        # findings
        if "findings" in feeds:
            since = parse_ts(state.get("findings_since")) or (now() - timedelta(days=7))
            for region in regions:
                try:
                    gd, note = await client.guardduty_findings(region, since)
                except CloudError as e:
                    if e.permission:
                        gd, note = [], f"{region}: GuardDuty not readable ({e.code}) — add guardduty:ListDetectors/ListFindings/GetFindings"
                    else:
                        raise
                if note:
                    c.notes.append(note)
                for f in gd:
                    svc = f.get("Service") or f.get("service") or {}
                    res = f.get("Resource") or f.get("resource") or {}
                    s3 = res.get("S3BucketDetails") or res.get("s3BucketDetails") or []
                    rid = ((res.get("InstanceDetails") or res.get("instanceDetails") or {}).get("InstanceId")
                           or (res.get("AccessKeyDetails") or res.get("accessKeyDetails") or {}).get("UserName")
                           or (s3[0].get("Name") if isinstance(s3, list) and s3 else None))
                    c.findings.append(Finding("GuardDuty", f.get("Id") or f.get("id"), sev_name(f.get("Severity") or f.get("severity")),
                                              f.get("Title") or f.get("title"), f.get("Description") or f.get("description"),
                                              f.get("Type") or f.get("type"), rid, res.get("ResourceType") or res.get("resourceType"),
                                              f.get("Region") or f.get("region") or region,
                                              "archived" if svc.get("Archived") or svc.get("archived") else "active",
                                              parse_ts(svc.get("EventFirstSeen") or svc.get("eventFirstSeen") or f.get("CreatedAt")),
                                              parse_ts(svc.get("EventLastSeen") or svc.get("eventLastSeen") or f.get("UpdatedAt")),
                                              {"count": svc.get("Count") or svc.get("count"), "accountId": f.get("AccountId")}))
                try:
                    sh, note = await client.securityhub_findings(region, since)
                except CloudError as e:
                    if e.permission:
                        sh, note = [], f"{region}: Security Hub not readable ({e.code}) — add securityhub:GetFindings"
                    else:
                        raise
                if note:
                    c.notes.append(note)
                for f in sh:
                    r0 = (f.get("Resources") or [{}])[0]
                    wf = (f.get("Workflow") or {}).get("Status") or ""
                    status = "resolved" if wf == "RESOLVED" else "suppressed" if wf == "SUPPRESSED" else ("archived" if f.get("RecordState") == "ARCHIVED" else "active")
                    c.findings.append(Finding("SecurityHub", f.get("Id"), sev_name((f.get("Severity") or {}).get("Label")), f.get("Title"),
                                              f.get("Description"), ", ".join(f.get("Types") or [])[:250] or f.get("GeneratorId"), r0.get("Id"),
                                              r0.get("Type"), f.get("Region") or r0.get("Region") or region, status,
                                              parse_ts(f.get("FirstObservedAt") or f.get("CreatedAt")), parse_ts(f.get("LastObservedAt") or f.get("UpdatedAt")),
                                              {"product": f.get("ProductName"), "compliance": (f.get("Compliance") or {}).get("Status"), "workflow": wf}))
            state["findings_since"] = (now() - timedelta(hours=1)).isoformat()
        # cost
        if "cost" in feeds:
            today = now().date()
            start = today - timedelta(days=cost_days)
            try:
                for rbt in await client.cost_and_usage(start, today + timedelta(days=1)):
                    day = date.fromisoformat((rbt.get("TimePeriod") or {}).get("Start", today.isoformat()))
                    for g in rbt.get("Groups") or []:
                        m = (g.get("Metrics") or {}).get("UnblendedCost") or {}
                        try:
                            amt = float(m.get("Amount") or 0)
                        except ValueError:
                            continue
                        c.costs.append(Cost(day, (g.get("Keys") or ["?"])[0][:250], amt, m.get("Unit"), bool(rbt.get("Estimated"))))
            except CloudError as e:
                if e.permission or e.code in ("DataUnavailableException",):
                    c.notes.append(f"cost not available ({e.code}) — enable Cost Explorer and add ce:GetCostAndUsage")
                else:
                    raise
    except BudgetExhausted as e:
        c.partial = True
        c.notes.append(str(e))
    return c
