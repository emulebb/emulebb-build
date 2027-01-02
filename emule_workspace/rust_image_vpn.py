"""Local VPN image qualification against a source-bound archive and a private gateway."""
from __future__ import annotations

import json
import re
import subprocess


def controlled_case(lease: bool, nat_pmp: bool, shared: str | None) -> str | None:
    """Each run has one port owner and one evidence contract."""
    if shared not in (None, "ipv4", "kad-index") or sum((lease, nat_pmp, shared is not None)) > 1:
        raise RuntimeError("Select a single controlled VPN scenario per local run")
    if shared:
        return "shared-" + shared
    return "lease" if lease else "nat-pmp" if nat_pmp else None


def _require_observations(proof: dict, **expected) -> None:
    if not isinstance(proof, dict) or any(
        type(proof.get(key)) is not type(value) or proof[key] != value for key, value in expected.items()
    ):
        raise RuntimeError("Controlled lease evidence differs from the local image or scenario")


def _shared_block_digest(variant: int) -> str:
    """Check the bytes of a specific private transfer, even if a different job also completed."""
    from hashlib import sha256

    return sha256(bytes([variant]) + (bytes(range(256)) * 128)[1:]).hexdigest()


def _verify_shared_transfers(proof: dict) -> None:
    """One translated reader, an unavailable hairpin and two distinct surviving routes."""
    assignments = proof.get("assignments")
    if not isinstance(assignments, list) or len(assignments) != 1:
        raise RuntimeError("Expected one shared reader grant")
    _verify_vpn_witnesses(assignments)
    _require_observations(assignments[0], address="10.77.0.240", public="198.51.100.7", port=45679,
                          listener=45678, matchingListeners=True)
    summary = proof.get("sharedIpv4")
    _require_observations(summary, publicIp="198.51.100.7", advertisedTcp=45679, boundTcp=45678,
                          sameDaemon=True, sameServerSession=True, offTunnelPeerDnsPackets=0)
    interval = summary.get("noRepeatObservationSeconds")
    if type(interval) not in (int, float) or not 5 <= interval < float("inf"):
        raise RuntimeError("Missing bounded observation of a refused hairpin")
    for phase, sends in (("before", (0, 0, 0)), ("allowed", (1, 0, 0)), ("refusalArmed", (0, 0, 0)),
                         ("refused", (1, 1, 0)), ("held", (1, 1, 0)), ("recovered", (1, 1, 0)),
                         ("sameIpControl", (1, 1, 1))):
        _require_observations(summary.get(phase), hairpinSyn=sends[0], offExitSyn=sends[1],
                              siblingSyn=sends[2], directPrivateSyn=0)
    jobs = set()
    for variant, (role, target) in enumerate((
        ("hairpin", "198.51.100.7:45678"), ("off-exit", "203.0.113.20:45678"), ("sibling", "198.51.100.7:45681"),
    ), 1):
        job = summary.get(role)
        _require_observations(job, state="completed", fileBytes=32768, deliveredSha256=_shared_block_digest(variant))
        job_id, digest, wire = job.get("jobId"), job.get("fileHash"), job.get("wire")
        if (not isinstance(job_id, str) or not re.fullmatch(r"[1-9][0-9]{0,18}", job_id) or job_id in jobs
                or not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{32}", digest)
                or not isinstance(wire, list) or len(wire) != 2):
            raise RuntimeError("Missing distinct shared transfer jobs or wire events")
        jobs.add(job_id)
        for row, kind in zip(wire, ("sharedRequest", "sharedBlock"), strict=True):
            _require_observations(row, kind=kind, role=role, hash=digest, target=target, privatePort=4679 + variant,
                                  reader=summary["publicIp"], readerPort=summary["advertisedTcp"])
        _require_observations(wire[1], sentBytes=job["fileBytes"])


def _verify_shared_index(proof: dict) -> None:
    """Keep publisher admission, refresh, lookup and verified off-exit reads separate."""
    _require_observations(proof, assignments=[])
    index = proof.get("sharedKadIndex")
    _require_observations(index, readerKind="scripted", hairpinSynRejected=1, indexerDialBackSyn=0,
                          offTunnelPeerDnsPackets=0, thirdClaimCaptured=True, agedPublisher="A",
                          acceptedIncludesRefresh=True)
    phases = index.get("phases")
    if not isinstance(phases, list) or len(phases) != 4:
        raise RuntimeError("Missing shared Kad checkpoints")
    expected = (("publish", 3, 1, 0, 2), ("replay", 1, 1, 1, 2),
                ("expiry", 2, 2, 0, 1), ("reverseLarge", 3, 1, 0, 2))
    for row, (phase, accepted, refreshed, refused, retained) in zip(phases, expected, strict=True):
        replay = phase == "replay"
        transferred = 2 if replay else 0
        _require_observations(row, kind="indexPhase", phase=phase, index=["198.51.100.7", 45679],
                              publisherIp="203.0.113.20", reader="192.0.2.20", observedSenderPorts=[51001, 51002],
                              fileBytes=32768 + (2**32 if phase == "reverseLarge" else 0), accepted=accepted,
                              refreshed=refreshed, refused=refused, returned=retained, savedRows=retained,
                              connected=transferred, verifiedBlocks=transferred)
        blocks = row.get("blocks")
        if not isinstance(blocks, list) or len(blocks) != transferred:
            raise RuntimeError("Wrong number of shared Kad blocks")
        if replay:
            _require_observations(row, hairpinRejected=True)
            pending = {41001: b"kad-publisher-A!".hex(), 41002: b"kad-publisher-B!".hex()}
            for block in blocks:
                _require_observations(block, bytes=32768, sha256=_shared_block_digest(7))
                port = block.get("tcp")
                if type(port) is not int or port not in pending or block.get("id") != pending.pop(port):
                    raise RuntimeError("Expected both distinct Kad TCP sources")


def smoke_controlled(layout, docker, python, archive, reports, manifest, platform_proof, stream, *, case: str) -> None:
    """Apply the published Compose topology to the exact local Debian image just exercised."""
    from zipfile import ZipFile
    from .ci_linux_images import PYTHON_IMAGE
    from .release import _sha256

    if case not in ("lease", "nat-pmp", "shared-ipv4", "shared-kad-index"):
        raise RuntimeError("Unknown controlled VPN scenario")
    root = layout.emulebb_rust_repo_root / "packaging/docker"
    bundle = reports / "local-gluetun.zip"
    with ZipFile(bundle, "x") as staged:
        for name in ("compose.gluetun.example.yaml", "SETUP.md"):
            staged.writestr(name, (root / name).read_bytes())
        staged.writestr(".env", f"EMULEBB_IMAGE={manifest['image']}\n".encode("ascii"))
    output = docker.path(reports)
    filename = f"gluetun-{case}.json"
    mode = "--local-lease" if case == "lease" else "--local-nat-pmp"
    shared = case.startswith("shared-")
    command = [*docker.prefix, python, "-B", docker.path(layout.tests_repo_root) + "/scripts/smoke-rust-gluetun-controlled.py",
               "--image", manifest["image"], "--test-image", manifest["image"], "--bundle", output + "/" + bundle.name,
               "--report-path", output + "/" + filename, "--scratch-root", "/tmp",
               "--release-version", manifest["version"], "--expected-channel", "development",
               "--expected-source-sha", manifest["sourceSha"], "--platform", platform_proof["platform"],
               "--vpn-guard-mode", "block", mode, docker.path(archive.parent) + "/" + archive.name, PYTHON_IMAGE]
    if shared:
        command.append("--" + case)
    subprocess.run(command, stdout=stream, stderr=subprocess.STDOUT, check=True)
    proof = json.loads((reports / filename).read_text(encoding="utf-8"))
    schema = f"emulebb.rust.local-gluetun-{case}/1" if case != "lease" else "emulebb.rust.local-gluetun-lease/2"
    expected = {"schema": schema, "status": "passed", "cleanup": "passed",
                "publicationEligible": False, "archiveSha256": manifest["archiveSha256"], "bundleSha256": _sha256(bundle),
                "image": manifest["image"], "appSourceRevision": manifest["sourceSha"], "appChannel": "development",
                "appVersion": manifest["version"], "vpnGuardMode": "block", "peerImage": PYTHON_IMAGE,
                **{key: platform_proof[key] for key in ("imageManifestDigest", "imageConfigDigest", "platform")}}
    _require_observations(proof, **expected)
    if shared:
        _require_observations(proof, freshProfileSettings=True, tunnelTraffic=True, runtimeExecution="native",
                              runtimeImage=manifest["image"])
        if case == "shared-ipv4":
            _verify_shared_transfers(proof)
        else:
            _verify_shared_index(proof)
        return
    _require_observations(proof, tunnelIsolation=True, tunnelRecovery=True, manualDisconnectPreserved=True,
                          kadColdRestoreFromSqlite=True, kadClearedContactsPreserved=True)
    nat_pmp = case == "nat-pmp"
    observations = proof.get("assignments")
    resets = proof.get("tunnelResets")
    if (not isinstance(resets, list) or len(resets) != 2
            or not isinstance(observations, list) or len(observations) != (3 if nat_pmp else 4)):
        raise RuntimeError("Controlled lease evidence differs from the local image or recovery contract")
    if nat_pmp:
        _verify_gateway_assignments(observations, resets, proof.get("withdrawals"))
    else:
        _verify_local_assignments(observations, resets)
        _verify_local_transfer(proof.get("transfer"), observations)


def _verify_local_transfer(receipt: dict | None, assignments: list[dict]) -> None:
    """Correlate the two grants and verified bytes with the exact known file across a cold restart."""
    digest = "7dc3b40b760e472c7c318322356cb81c19ce0f7e263ad22bb4a3b3569fbfbc9e"
    expected = [
        {"kind": kind, "sentBytes": size, "source": row["address"], "port": row["port"]}
        for kind, size, row in (("heldTail", 9_728_000, assignments[1]), ("transferTail", 184_320, assignments[2]))
    ]
    if (not isinstance(receipt, dict) or receipt.get("legs") != expected
            or not isinstance(receipt.get("jobId"), str) or not re.fullmatch(r"[1-9][0-9]{0,18}", receipt["jobId"])
            or receipt.get("fileHash") != "0dc7dd1252a06aaeb375715468c17bf4"
            or receipt.get("fileBytes") != 9_912_320 or receipt.get("lastState") != "completed"
            or receipt.get("initialVerifiedBytes") != 9_728_000 or receipt.get("offlineVerifiedBytes") != 9_728_000
            or receipt.get("deliveredSha256") != digest or receipt.get("coldSha256") != digest):
        raise RuntimeError("Incomplete download evidence across a controlled VPN reassignment")


def _verify_local_assignments(assignments: list[dict], resets: list[dict]) -> None:
    """Do not accept counters or an old address as proof of a replacement grant."""
    if len(assignments) != 4 or len(resets) != 2:
        raise RuntimeError("Missing stages in the local VPN port trial")
    _verify_vpn_witnesses(assignments)
    first, warm, changed, reused = assignments
    if ([item["address"] for item in assignments] != ["10.77.0.240", "10.77.0.240", "10.77.0.241", "10.77.0.242"]
            or len({first["port"], warm["port"], changed["port"]}) != 3 or changed["port"] != reused["port"]):
        raise RuntimeError("Expected a warm port change followed by changed and repeated tunnel ports")
    _verify_vpn_resets(assignments[1:], resets, nat_pmp=False)


def _verify_gateway_assignments(assignments: list[dict], resets: list[dict], withdrawals: list[dict] | None) -> None:
    """Reject a lease file, a listener-only proof or a grant with just one protocol refreshed."""
    if len(assignments) != 3 or len(resets) != 2:
        raise RuntimeError("Missing private gateway evidence")
    _verify_vpn_witnesses(assignments)
    _verify_vpn_resets(assignments, resets, nat_pmp=True)
    for index, row in enumerate(assignments):
        if (row["address"] != f"10.77.0.{240 + index}" or row["port"] != (45679 if index == 0 else 45680)
                or row.get("public") != f"198.51.100.{7 + index}" or row.get("listener") != 45678
                or row.get("matchingListeners") is not True or type(row.get("kadContacts")) is not int
                or row["kadContacts"] < 10 or any(type(row.get(field)) is not int or row[field] < 1
                                                  for field in ("tcpRenewals", "udpRenewals"))):
            raise RuntimeError("Missing protocol-specific renewal or changed gateway assignment")
    indices = [row["beforeIfindex"] for row in resets] + [resets[-1]["afterIfindex"]]
    if withdrawals != [{"index": i, "address": row["address"]} for i, row in zip(indices, assignments, strict=True)]:
        raise RuntimeError("Missing withdrawal on a retired tunnel")


def _verify_vpn_witnesses(assignments: list[dict]) -> None:
    for item in assignments:
        if (not isinstance(item, dict) or item.get("ed2kHighId") is not True or item.get("kadConnected") is not True
                or not isinstance(item.get("matchedPort"), list)
                or not all(isinstance(kind, str) for kind in item["matchedPort"])
                or not {"ed2kLogin", "helloAnswer", "inboundPong", "kadExchange"} <= set(item["matchedPort"])
                or type(item.get("port")) is not int or not 1 <= item["port"] <= 65535
                or not isinstance(item.get("address"), str) or not item["address"]):
            raise RuntimeError("Missing matched inbound transport evidence for a local VPN port")


def _verify_vpn_resets(assignments: list[dict], resets: list[dict], *, nat_pmp: bool) -> None:
    last_index = None
    for row, before, after in zip(resets, assignments[:2], assignments[1:], strict=True):
        if (not isinstance(row, dict) or row.get("beforeIpv4") != before["address"] or row.get("afterIpv4") != after["address"]
                or any(type(row.get(name)) is not int or row[name] <= 0 for name in ("beforeIfindex", "afterIfindex"))
                or row.get("ipv4Changed") is not True or row.get("kadExchange") is not True or row.get("ed2kHighId") is not True
                or (last_index is not None and row["beforeIfindex"] != last_index)
                or row["beforeIfindex"] == row["afterIfindex"] or row.get("sameDaemon") is not True
                or row.get("authenticatedRestContinuous") is not True
                or type(row.get("offTunnelPeerDnsPackets")) is not int or row["offTunnelPeerDnsPackets"] != 0
                or row.get("tcpNatPmp") is not nat_pmp or row.get("udpNatPmp") is not nat_pmp):
            raise RuntimeError("The tunnel reset does not prove isolated same-daemon recovery")
        last_index = row["afterIfindex"]
