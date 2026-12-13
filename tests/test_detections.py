from copy import deepcopy
from rahegate.detections import detect, _world_open


def test_fixture_has_six_findings(snapshot):
    found = detect(snapshot)
    assert len(found) == 6
    assert {f.control_id for f in found} == {
        "S3_PAB_INCOMPLETE", "EC2_WORLD_SSH", "EC2_WORLD_RDP",
        "IAM_OLD_ACTIVE_KEY", "RDS_PUBLIC_ACCESS", "CLOUDTRAIL_NO_MULTI_REGION"}


def test_deterministic_fingerprint(snapshot):
    a = detect(snapshot)
    b = detect(deepcopy(snapshot))
    assert [f.id for f in a] == [f.id for f in b]
    assert len({f.id for f in a}) == len(a)


def test_only_incomplete_bucket_detected(snapshot):
    found = [f for f in detect(snapshot) if f.control_id == "S3_PAB_INCOMPLETE"]
    assert len(found) == 1
    assert found[0].resource_id == "rahegate-demo-artifacts"
    assert "BlockPublicPolicy" not in found[0].evidence["missing_flags"]


def test_world_open_port_ranges_and_ipv6():
    assert _world_open({"IpProtocol": "tcp", "FromPort": 20, "ToPort": 30,
                        "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}, 22) == ["0.0.0.0/0"]
    assert _world_open({"IpProtocol": "-1", "Ipv6Ranges": [{"CidrIpv6": "::/0"}]}, 3389) == ["::/0"]


def test_does_not_flag_restricted_ports():
    assert not _world_open({"IpProtocol": "tcp", "FromPort": 80, "ToPort": 80,
                            "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}, 22)
    assert not _world_open({"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
                            "IpRanges": [{"CidrIp": "10.10.0.0/16"}]}, 22)
    assert not _world_open({"IpProtocol": "udp", "FromPort": 22, "ToPort": 22,
                            "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}, 22)


def test_normalized_all_protocol_and_invalid_cidr():
    assert _world_open({"IpProtocol": "-1", "IpRanges": [{"CidrIp": "invalid"}, {"CidrIp": "0.0.0.0/0"}]}, 22) == ["0.0.0.0/0"]


def test_inactive_and_recent_keys_are_ignored(snapshot):
    snapshot["iam_keys"] = [{"access_key_id": "one", "age_days": 300, "status": "Inactive"},
                            {"access_key_id": "two", "age_days": 12, "status": "Active"}]
    assert not [f for f in detect(snapshot) if f.control_id == "IAM_OLD_ACTIVE_KEY"]


def test_cloudtrail_multiregion_avoids_incomplete_finding(snapshot):
    snapshot["cloudtrail_trails"] = [{"name": "org", "is_multi_region": True}]
    assert not [f for f in detect(snapshot) if f.control_id == "CLOUDTRAIL_NO_MULTI_REGION"]


def test_cloudtrail_not_checked_does_not_claim_noncompliance(snapshot):
    del snapshot["cloudtrail_trails"]
    assert not [f for f in detect(snapshot) if f.control_id == "CLOUDTRAIL_NO_MULTI_REGION"]
