"""MCP server for cloud security (AWS).

Provides tools to query AWS resources, IAM permissions, CloudTrail events,
and security group configurations for incident investigation.

Environment variables:
    AWS_PROFILE: AWS CLI profile to use (optional, uses default if not set)
    AWS_REGION: Default AWS region (default: us-east-1)
    AWS_ACCESS_KEY_ID: AWS access key (alternative to AWS_PROFILE)
    AWS_SECRET_ACCESS_KEY: AWS secret key (alternative to AWS_PROFILE)
"""

from __future__ import annotations

import json
import os
from datetime import datetime, timedelta, timezone
from typing import Any

import boto3
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("cloud-security")

AWS_REGION = os.environ.get("AWS_REGION", "us-east-1")


def _session() -> boto3.Session:
    profile = os.environ.get("AWS_PROFILE")
    if profile:
        return boto3.Session(profile_name=profile, region_name=AWS_REGION)
    return boto3.Session(region_name=AWS_REGION)


def _serialize(obj: Any) -> Any:
    """Make boto3 responses JSON-serializable."""
    if isinstance(obj, datetime):
        return obj.isoformat()
    if isinstance(obj, bytes):
        return obj.decode("utf-8", errors="replace")
    if isinstance(obj, dict):
        return {k: _serialize(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_serialize(i) for i in obj]
    return obj


@mcp.tool()
async def get_account_info() -> str:
    """Get AWS account information and caller identity.

    Returns:
        JSON string with account ID, ARN, user ID, account aliases,
        and organization details if available.
    """
    session = _session()
    sts = session.client("sts")
    iam = session.client("iam")

    identity = sts.get_caller_identity()
    try:
        aliases = iam.list_account_aliases().get("AccountAliases", [])
    except Exception:
        aliases = []

    org_info = None
    try:
        orgs = session.client("organizations")
        account = orgs.describe_account(AccountId=identity["Account"])
        org_info = _serialize(account.get("Account"))
    except Exception:
        pass

    return json.dumps(
        {
            "account_id": identity.get("Account"),
            "arn": identity.get("Arn"),
            "user_id": identity.get("UserId"),
            "aliases": aliases,
            "organization": org_info,
        },
        indent=2,
    )


@mcp.tool()
async def describe_resource(
    service: str,
    resource_type: str,
    resource_id: str,
    region: str | None = None,
) -> str:
    """Describe an AWS resource by service, type, and ID.

    Supports common resource types across EC2, S3, Lambda, RDS, and IAM.

    Args:
        service: AWS service name (ec2, s3, lambda, rds, iam).
        resource_type: Resource type (instance, bucket, function, db_instance, role).
        resource_id: The resource identifier (instance ID, bucket name, function name, etc.).
        region: AWS region override (optional).

    Returns:
        JSON string with the resource description from the AWS API.
    """
    session = _session()
    target_region = region or AWS_REGION
    client = session.client(service, region_name=target_region)

    resource_map: dict[tuple[str, str], tuple[str, dict]] = {
        ("ec2", "instance"): ("describe_instances", {"InstanceIds": [resource_id]}),
        ("ec2", "security_group"): ("describe_security_groups", {"GroupIds": [resource_id]}),
        ("ec2", "vpc"): ("describe_vpcs", {"VpcIds": [resource_id]}),
        ("s3", "bucket"): ("get_bucket_location", {"Bucket": resource_id}),
        ("lambda", "function"): ("get_function", {"FunctionName": resource_id}),
        ("rds", "db_instance"): ("describe_db_instances", {"DBInstanceIdentifier": resource_id}),
        ("iam", "role"): ("get_role", {"RoleName": resource_id}),
        ("iam", "user"): ("get_user", {"UserName": resource_id}),
    }

    key = (service.lower(), resource_type.lower())
    if key not in resource_map:
        return json.dumps(
            {
                "error": f"Unsupported resource type: {service}/{resource_type}",
                "supported": [f"{s}/{r}" for s, r in resource_map.keys()],
            },
            indent=2,
        )

    method_name, params = resource_map[key]
    method = getattr(client, method_name)
    response = method(**params)
    response.pop("ResponseMetadata", None)

    return json.dumps(_serialize(response), indent=2)


@mcp.tool()
async def get_iam_permissions(
    principal_type: str,
    principal_name: str,
) -> str:
    """Get IAM permissions for a user or role.

    Lists attached policies, inline policies, and group memberships (for users).

    Args:
        principal_type: Either "user" or "role".
        principal_name: The IAM user or role name.

    Returns:
        JSON string with attached managed policies, inline policy names,
        and group memberships (for users).
    """
    session = _session()
    iam = session.client("iam")

    result: dict[str, Any] = {
        "principal_type": principal_type,
        "principal_name": principal_name,
        "attached_policies": [],
        "inline_policies": [],
    }

    if principal_type.lower() == "user":
        attached = iam.list_attached_user_policies(UserName=principal_name)
        result["attached_policies"] = [
            {"name": p["PolicyName"], "arn": p["PolicyArn"]}
            for p in attached.get("AttachedPolicies", [])
        ]

        inline = iam.list_user_policies(UserName=principal_name)
        result["inline_policies"] = inline.get("PolicyNames", [])

        groups = iam.list_groups_for_user(UserName=principal_name)
        result["groups"] = [
            {
                "name": g["GroupName"],
                "arn": g["Arn"],
            }
            for g in groups.get("Groups", [])
        ]

    elif principal_type.lower() == "role":
        attached = iam.list_attached_role_policies(RoleName=principal_name)
        result["attached_policies"] = [
            {"name": p["PolicyName"], "arn": p["PolicyArn"]}
            for p in attached.get("AttachedPolicies", [])
        ]

        inline = iam.list_role_policies(RoleName=principal_name)
        result["inline_policies"] = inline.get("PolicyNames", [])

        try:
            role = iam.get_role(RoleName=principal_name)
            trust = role["Role"].get("AssumeRolePolicyDocument", {})
            result["trust_policy"] = _serialize(trust)
        except Exception:
            pass

    return json.dumps(result, indent=2)


@mcp.tool()
async def get_cloudtrail_events(
    lookup_attribute: str,
    lookup_value: str,
    time_range_hours: int = 24,
    max_results: int = 50,
    region: str | None = None,
) -> str:
    """Search CloudTrail events by attribute.

    Args:
        lookup_attribute: Attribute to search by. Options: EventName, ResourceName,
                          ResourceType, EventSource, Username, EventId, AccessKeyId.
        lookup_value: The value to match for the lookup attribute.
        time_range_hours: How many hours back to search (1-720, default 24).
        max_results: Maximum events to return (1-50).
        region: AWS region override (optional).

    Returns:
        JSON string with matching CloudTrail events including event name, time,
        source IP, user identity, resources, and error information.
    """
    session = _session()
    target_region = region or AWS_REGION
    ct = session.client("cloudtrail", region_name=target_region)

    end_time = datetime.now(timezone.utc)
    start_time = end_time - timedelta(hours=min(time_range_hours, 720))

    response = ct.lookup_events(
        LookupAttributes=[
            {
                "AttributeKey": lookup_attribute,
                "AttributeValue": lookup_value,
            }
        ],
        StartTime=start_time,
        EndTime=end_time,
        MaxResults=min(max_results, 50),
    )

    events = []
    for event in response.get("Events", []):
        cloud_trail_event = json.loads(event.get("CloudTrailEvent", "{}"))
        events.append(
            {
                "event_name": event.get("EventName"),
                "event_time": _serialize(event.get("EventTime")),
                "event_source": cloud_trail_event.get("eventSource"),
                "source_ip": cloud_trail_event.get("sourceIPAddress"),
                "user_agent": cloud_trail_event.get("userAgent"),
                "user_identity": {
                    "type": cloud_trail_event.get("userIdentity", {}).get("type"),
                    "arn": cloud_trail_event.get("userIdentity", {}).get("arn"),
                    "principal_id": cloud_trail_event.get("userIdentity", {}).get("principalId"),
                },
                "resources": [
                    {
                        "type": r.get("ResourceType"),
                        "name": r.get("ResourceName"),
                    }
                    for r in event.get("Resources", [])
                ],
                "error_code": cloud_trail_event.get("errorCode"),
                "error_message": cloud_trail_event.get("errorMessage"),
                "read_only": cloud_trail_event.get("readOnly"),
                "aws_region": cloud_trail_event.get("awsRegion"),
            }
        )

    return json.dumps(
        {
            "lookup_attribute": lookup_attribute,
            "lookup_value": lookup_value,
            "time_range_hours": time_range_hours,
            "total_events": len(events),
            "events": events,
        },
        indent=2,
    )


@mcp.tool()
async def get_security_groups(
    vpc_id: str | None = None,
    group_ids: list[str] | None = None,
    region: str | None = None,
) -> str:
    """List and describe EC2 security groups.

    Args:
        vpc_id: Filter by VPC ID (optional).
        group_ids: List of specific security group IDs to describe (optional).
        region: AWS region override (optional).

    Returns:
        JSON string with security groups including inbound/outbound rules,
        with open-to-internet rules flagged.
    """
    session = _session()
    target_region = region or AWS_REGION
    ec2 = session.client("ec2", region_name=target_region)

    filters: list[dict] = []
    params: dict[str, Any] = {}

    if vpc_id:
        filters.append({"Name": "vpc-id", "Values": [vpc_id]})
    if filters:
        params["Filters"] = filters
    if group_ids:
        params["GroupIds"] = group_ids

    response = ec2.describe_security_groups(**params)
    groups = response.get("SecurityGroups", [])

    open_cidrs = {"0.0.0.0/0", "::/0"}

    result = []
    for sg in groups:
        inbound_rules = []
        open_inbound = []
        for rule in sg.get("IpPermissions", []):
            formatted = _format_sg_rule(rule)
            inbound_rules.append(formatted)
            for cidr_range in rule.get("IpRanges", []):
                if cidr_range.get("CidrIp") in open_cidrs:
                    open_inbound.append(formatted)
            for cidr_range in rule.get("Ipv6Ranges", []):
                if cidr_range.get("CidrIpv6") in open_cidrs:
                    open_inbound.append(formatted)

        outbound_rules = [
            _format_sg_rule(rule)
            for rule in sg.get("IpPermissionsEgress", [])
        ]

        result.append(
            {
                "group_id": sg.get("GroupId"),
                "group_name": sg.get("GroupName"),
                "description": sg.get("Description"),
                "vpc_id": sg.get("VpcId"),
                "inbound_rules": inbound_rules,
                "outbound_rules": outbound_rules,
                "open_to_internet": open_inbound,
                "tags": {
                    t["Key"]: t["Value"] for t in sg.get("Tags", [])
                },
            }
        )

    return json.dumps(
        {
            "region": target_region,
            "total_groups": len(result),
            "security_groups": result,
        },
        indent=2,
    )


def _format_sg_rule(rule: dict[str, Any]) -> dict[str, Any]:
    """Format a security group rule for readability."""
    protocol = rule.get("IpProtocol", "-1")
    if protocol == "-1":
        protocol = "all"

    from_port = rule.get("FromPort")
    to_port = rule.get("ToPort")
    if from_port == to_port and from_port is not None:
        port_range = str(from_port)
    elif from_port is not None and to_port is not None:
        port_range = f"{from_port}-{to_port}"
    else:
        port_range = "all"

    sources = []
    for cidr in rule.get("IpRanges", []):
        sources.append(cidr.get("CidrIp", ""))
    for cidr in rule.get("Ipv6Ranges", []):
        sources.append(cidr.get("CidrIpv6", ""))
    for sg_ref in rule.get("UserIdGroupPairs", []):
        sources.append(sg_ref.get("GroupId", ""))
    for prefix in rule.get("PrefixListIds", []):
        sources.append(prefix.get("PrefixListId", ""))

    return {
        "protocol": protocol,
        "port_range": port_range,
        "sources": sources,
    }


if __name__ == "__main__":
    mcp.run()
