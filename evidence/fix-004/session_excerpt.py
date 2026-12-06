def valid_session(session, coordinator, now):
    keys = {"design", "head", "tree", "uid", "host_sha256", "coordinator",
            "coordinator_identity", "inputs_sha256", "qualification_sha256",
            "owner_decision_sha256", "expires_epoch", "risk_accepted"}
    require(type(session) is dict and set(session) == keys, "invalid session fields")
    require(session["design"] == DESIGN and session["head"] == HEAD and session["tree"] == TREE,
            "source/contract mismatch")
    require(type(session["uid"]) is int and session["uid"] == os.geteuid() != 0
            and os.getuid() == os.geteuid(), "wrong UID")
    require(session["coordinator"] == str(coordinator)
            and session["coordinator_identity"] == domain_identity(coordinator), "wrong coordinator")
    require(all(is_digest(session[k]) for k in ("host_sha256", "inputs_sha256",
            "qualification_sha256", "owner_decision_sha256")), "missing identity binding")
    require(session["risk_accepted"] is True and type(session["expires_epoch"]) is int
            and now + 300 <= session["expires_epoch"], "risk/expiry gate")
    return digest(session)

