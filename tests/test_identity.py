from rahegate.identity import allowed, human_identity

ROLES = ["RaheGateApprover"]


def test_iam_users_are_people_including_paths_and_case():
    assert human_identity("arn:aws:iam::123456789012:user/alice", ROLES) == "123456789012:alice"
    assert human_identity("arn:aws:iam::123456789012:user/eng/Alice", ROLES) == "123456789012:alice"


def test_identity_center_and_enforced_sessions_are_people():
    sso = "arn:aws:sts::123456789012:assumed-role/AWSReservedSSO_Admin_0123abcd/alice@example.com"
    assert human_identity(sso, ROLES) == "123456789012:alice@example.com"
    assert human_identity("arn:aws:sts::123456789012:assumed-role/RaheGateApprover/alice", ROLES) == \
        "123456789012:alice"


def test_caller_chosen_session_names_are_not_people():
    assert human_identity("arn:aws:sts::123456789012:assumed-role/DeveloperRole/alice", ROLES) is None
    assert human_identity("arn:aws:sts::123456789012:assumed-role/RaheGateApprover/alice", []) is None
    assert human_identity("arn:aws:iam::123456789012:root", ROLES) is None
    assert human_identity(None, ROLES) is None


def test_patterns_are_exact_globs():
    pattern = ["arn:aws:sts::123456789012:assumed-role/RaheGateApprover/*"]
    assert allowed("arn:aws:sts::123456789012:assumed-role/RaheGateApprover/alice", pattern)
    assert not allowed("arn:aws:sts::123456789012:assumed-role/RaheGateApproverX/alice", pattern)
    assert not allowed(None, pattern)
