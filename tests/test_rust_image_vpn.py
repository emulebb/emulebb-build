"""Isolate VPN proof from general OCI build and runtime checks."""
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from emule_workspace import rust_image_vpn


@pytest.mark.parametrize("case", ["lease", "nat-pmp", "shared-ipv4", "shared-kad-index"])
def test_local_lease_exercises_tested_archive_and_rejects_mismatched_evidence(tmp_path, monkeypatch, case):
    from zipfile import ZipFile
    from emule_workspace.ci_linux_images import PYTHON_IMAGE

    templates = tmp_path / "packaging/docker"
    templates.mkdir(parents=True)
    for name in ("compose.gluetun.example.yaml", "SETUP.md"):
        (templates / name).write_bytes(b"clean contents")
    manifest = {"image": "local/emulebb-rust:0.1.2-debian", "sourceSha": "c" * 40, "version": "0.1.2",
                "archiveSha256": "d" * 64}
    proof = {"platform": "linux/amd64", "imageManifestDigest": "sha256:" + "a" * 64, "imageConfigDigest": "sha256:" + "b" * 64}
    layout = SimpleNamespace(emulebb_rust_repo_root=tmp_path, tests_repo_root=tmp_path)
    docker = SimpleNamespace(prefix=[], path=str)

    def campaign(command, **kwargs):
        def arg(name):
            return command[command.index(name) + 1]

        assert kwargs["check"] and "timeout" not in kwargs
        assert arg("--expected-channel") == "development" and arg("--expected-source-sha") == manifest["sourceSha"]
        assert arg("--vpn-guard-mode") == "block" and arg("--image") == arg("--test-image") == manifest["image"]
        mode = "--local-lease" if case == "lease" else "--local-nat-pmp"
        suffix = [mode, str(tmp_path) + "/image.oci.tar", PYTHON_IMAGE]
        if case.startswith("shared-"):
            suffix.append("--" + case)
        assert command[-len(suffix):] == suffix
        assert Path(arg("--report-path")).name == f"gluetun-{case}.json"
        with ZipFile(arg("--bundle")) as bundle:
            assert bundle.read(".env") == b"EMULEBB_IMAGE=local/emulebb-rust:0.1.2-debian\n"
            assert bundle.read("compose.gluetun.example.yaml") == b"clean contents"
        Path(arg("--report-path")).write_text(json.dumps({"status": "passed", "schema": "emulebb.rust.gluetun-controlled-smoke/2"}))

    monkeypatch.setattr(rust_image_vpn.subprocess, "run", campaign)
    with pytest.raises(RuntimeError, match="Controlled lease evidence"):
        rust_image_vpn.smoke_controlled(layout, docker, "python3", tmp_path / "image.oci.tar",
                                        tmp_path, manifest, proof, None, case=case)


def test_choose_one_controlled_case():
    choose = rust_image_vpn.controlled_case
    assert choose(False, False, None) is None
    assert choose(True, False, None) == "lease"
    assert choose(False, True, None) == "nat-pmp"
    assert choose(False, False, "ipv4") == "shared-ipv4"
    assert choose(False, False, "kad-index") == "shared-kad-index"
    for args in ((True, True, None), (False, False, "unknown"), (True, False, "ipv4"), (False, True, "kad-index")):
        with pytest.raises(RuntimeError, match="single controlled"):
            choose(*args)


def _fixture_digest(variant):
    return hashlib.sha256(bytes([variant]) + bytes(range(1, 256)) + bytes(range(256)) * 127).hexdigest()


def test_shared_ip_requires_a_stable_reader_and_all_three_transfers():
    ip = "198.51.100.7"
    proof = dict(publicIp=ip, advertisedTcp=45679, boundTcp=45678, sameDaemon=True, sameServerSession=True,
                 offTunnelPeerDnsPackets=0, noRepeatObservationSeconds=5)
    grant = dict(address="10.77.0.240", public=ip, port=45679, listener=45678, matchingListeners=True,
                 ed2kHighId=True, kadConnected=True, matchedPort=["ed2kLogin", "helloAnswer", "inboundPong", "kadExchange"])
    for phase in ("before", "allowed", "refusalArmed", "refused", "held", "recovered", "sameIpControl"):
        proof[phase] = dict(hairpinSyn=int(phase not in ("before", "refusalArmed")), directPrivateSyn=0,
                            offExitSyn=int(phase in ("refused", "held", "recovered", "sameIpControl")),
                            siblingSyn=int(phase == "sameIpControl"))
    endpoints = ["198.51.100.7:45678", "203.0.113.20:45678", "198.51.100.7:45681"]
    for i, role in enumerate(("hairpin", "off-exit", "sibling"), 1):
        leg = dict(hash=str(i) * 32, role=role, reader=ip, readerPort=45679, privatePort=4679 + i, target=endpoints[i - 1])
        proof[role] = dict(jobId=str(i), fileHash=leg["hash"], state="completed", fileBytes=32768,
                           deliveredSha256=_fixture_digest(i),
                           wire=[dict(leg, kind="sharedRequest"), dict(leg, kind="sharedBlock", sentBytes=32768)])
    receipt = dict(assignments=[grant], sharedIpv4=proof)
    rust_image_vpn._verify_shared_transfers(receipt)
    for row, key, invalid in (
        (proof, "sameServerSession", False), (proof["held"], "hairpinSyn", 2),
        (proof["sibling"], "jobId", "1"), (proof["off-exit"], "deliveredSha256", _fixture_digest(1)),
        (proof["hairpin"]["wire"][1], "sentBytes", 0), (grant, "listener", 45679),
    ):
        original, row[key] = row[key], invalid
        with pytest.raises(RuntimeError):
            rust_image_vpn._verify_shared_transfers(receipt)
        row[key] = original


def test_shared_kad_requires_independent_replay_and_verified_blocks():
    base = dict(kind="indexPhase", index=["198.51.100.7", 45679], publisherIp="203.0.113.20", reader="192.0.2.20",
                fileBytes=32768, observedSenderPorts=[51001, 51002], accepted=3, refreshed=1, refused=0,
                savedRows=2, returned=2, connected=0, verifiedBlocks=0, blocks=[])
    blocks = [dict(id=source.hex(), tcp=port, bytes=32768, sha256=_fixture_digest(7))
              for source, port in ((b"kad-publisher-B!", 41002), (b"kad-publisher-A!", 41001))]
    replay = dict(base, phase="replay", accepted=1, refused=1, connected=2, verifiedBlocks=2, blocks=blocks, hairpinRejected=True)
    phases = [dict(base, phase="publish"), replay,
              dict(base, phase="expiry", accepted=2, refreshed=2, savedRows=1, returned=1),
              dict(base, phase="reverseLarge", fileBytes=2**32 + 32768)]
    index = dict(phases=phases, readerKind="scripted", acceptedIncludesRefresh=True, hairpinSynRejected=1,
                 indexerDialBackSyn=0, offTunnelPeerDnsPackets=0, thirdClaimCaptured=True, agedPublisher="A")
    receipt = dict(assignments=[], sharedKadIndex=index)
    rust_image_vpn._verify_shared_index(receipt)
    for row, key, invalid in (
        (blocks[1], "tcp", 41002), (blocks[0], "id", blocks[1]["id"]),
        (replay, "connected", 1), (replay, "refused", True),
        (index, "offTunnelPeerDnsPackets", False), (index, "indexerDialBackSyn", 1), (index, "phases", phases[:-1]),
        (phases[2], "savedRows", 2), (phases[3], "fileBytes", 32768),
    ):
        original, row[key] = row[key], invalid
        with pytest.raises(RuntimeError):
            rust_image_vpn._verify_shared_index(receipt)
        row[key] = original


@pytest.mark.parametrize("fault", [
    None, "old", "internal", "tcp", "udp", "wrong_role", "withdrawal", "udp_only", "empty", "issuer", "port",
])
def test_controlled_nat_pmp_requires_independent_translated_and_renewed_ports(fault):
    addresses = ["10.77.0.240", "10.77.0.241", "10.77.0.242"]
    evidence = [
        dict(ed2kHighId=True, kadConnected=True, address=host, port=port, listener=45678, matchingListeners=True,
             public=f"198.51.100.{i + 7}", tcpRenewals=2, udpRenewals=1, kadContacts=10,
             matchedPort=["ed2kLogin", "helloAnswer", "inboundPong", "kadExchange"])
        for i, (host, port) in enumerate(zip(addresses, (45679, 45680, 45680), strict=True))
    ]
    resets = [
        dict(beforeIpv4=addresses[i], afterIpv4=addresses[i + 1], beforeIfindex=i + 4, afterIfindex=i + 5,
             ipv4Changed=True, kadExchange=True, ed2kHighId=True, sameDaemon=True, authenticatedRestContinuous=True,
             offTunnelPeerDnsPackets=0, tcpNatPmp=True, udpNatPmp=True)
        for i in (0, 1)
    ]
    withdrawals = [{"index": i + 4, "address": address} for i, address in enumerate(addresses)]

    def verify():
        rust_image_vpn._verify_gateway_assignments(evidence, resets, withdrawals)

    if fault is None:
        verify()
        return
    if fault == "withdrawal":
        withdrawals.pop()
    elif fault == "empty":
        evidence.clear()
    elif fault == "wrong_role":
        resets[0].update(udpNatPmp=False)
    elif fault == "udp_only":
        evidence[1]["matchedPort"].remove("helloAnswer")
    else:
        key, value = {"old": ("address", addresses[0]), "internal": ("listener", 45680),
                      "tcp": ("tcpRenewals", 0), "udp": ("udpRenewals", True),
                      "issuer": ("public", "198.51.100.7"), "port": ("port", 45679)}[fault]
        evidence[1][key] = value
    with pytest.raises(RuntimeError):
        verify()


@pytest.mark.parametrize("fault", [None, "prefix", "early", "overlap", "cold", "status", "stale", "identity", "missing"])
def test_vpn_transfer_requires_original_prefix_and_distinct_legs(fault):
    grants = [{}, {"address": "10.77.0.240", "port": 45679}, {"address": "10.77.0.241", "port": 45680}]
    legs = [dict(kind="heldTail", sentBytes=9_728_000, source="10.77.0.240", port=45679),
            dict(kind="transferTail", sentBytes=184_320, source="10.77.0.241", port=45680)]
    digest = "7dc3b40b760e472c7c318322356cb81c19ce0f7e263ad22bb4a3b3569fbfbc9e"
    proof = dict(jobId="7", fileHash="0dc7dd1252a06aaeb375715468c17bf4", fileBytes=9_912_320, lastState="completed",
                 initialVerifiedBytes=9_728_000, offlineVerifiedBytes=9_728_000,
                 deliveredSha256=digest, coldSha256=digest, legs=legs)
    if fault is None:
        rust_image_vpn._verify_local_transfer(proof, grants)
        return
    if fault == "prefix":
        proof["offlineVerifiedBytes"] -= 1
    elif fault == "early":
        legs.reverse()
    elif fault == "overlap":
        legs[1]["sentBytes"] += 1
    elif fault == "cold":
        proof["coldSha256"] = "0" * 64
    elif fault == "status":
        proof["lastState"] = "stopped"
    elif fault == "stale":
        legs[1]["port"] = 45679
    elif fault == "identity":
        proof["jobId"] = 7
    else:
        proof = None
    with pytest.raises(RuntimeError, match="Incomplete download"):
        rust_image_vpn._verify_local_transfer(proof, grants)


@pytest.mark.parametrize("fault", [
    None, "missing", "stale", "old_port", "repeated", "listener", "udp", "mixed", "rest", "restart", "competing",
    "ifindex", "different_host", "isolation", "dns_flags", "malformed", "high_id",
])
def test_local_gluetun_reader_requires_a_continuous_chain_of_witnesses(fault):
    addresses = ["10.77.0.240", "10.77.0.240", "10.77.0.241", "10.77.0.242"]
    ports = [45678, 45679, 45680, 45680]
    assignments = [
        dict(ed2kHighId=True, kadConnected=True, address=host, port=port,
             matchedPort=["ed2kLogin", "helloAnswer", "inboundPong", "kadExchange"])
        for host, port in zip(addresses, ports, strict=True)
    ]
    resets = [
        dict(beforeIpv4=addresses[i], afterIpv4=addresses[i + 1], beforeIfindex=i + 4, afterIfindex=i + 5,
             ipv4Changed=True, kadExchange=True, ed2kHighId=True, sameDaemon=True, authenticatedRestContinuous=True,
             offTunnelPeerDnsPackets=0, tcpNatPmp=False, udpNatPmp=False)
        for i in (1, 2)
    ]
    if fault is None:
        rust_image_vpn._verify_local_assignments(assignments, resets)
        return
    if fault == "missing":
        assignments.pop()
    elif fault == "mixed":
        resets[1]["beforeIfindex"] = 22
    elif fault == "ifindex":
        resets[0].pop("beforeIfindex")
    elif fault == "stale":
        assignments[2]["address"] = assignments[0]["address"]
    elif fault == "old_port":
        assignments[1]["port"] = assignments[0]["port"]
    elif fault == "repeated":
        assignments[3]["port"] += 1
    elif fault == "listener":
        assignments[2]["port"] = True
    elif fault == "udp":
        assignments[1]["matchedPort"].remove("inboundPong")
    elif fault == "malformed":
        assignments[1]["matchedPort"].append({})
    elif fault == "high_id":
        assignments[3]["ed2kHighId"] = 1
    else:
        key, value = {
            "restart": ("sameDaemon", False), "rest": ("authenticatedRestContinuous", False),
            "competing": ("udpNatPmp", True), "different_host": ("afterIpv4", "10.77.0.250"),
            "isolation": ("offTunnelPeerDnsPackets", 1), "dns_flags": ("offTunnelPeerDnsPackets", False),
        }[fault]
        resets[0][key] = value
    with pytest.raises(RuntimeError):
        rust_image_vpn._verify_local_assignments(assignments, resets)
