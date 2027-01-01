#!/usr/bin/env python3
"""Is this source what runs on Base? Compares a local build with the code at each address.

    forge build && python3 check_deployed.py [RPC_URL]

Standard library only. Values fixed in the constructor ("immutable") are zero in a build and
filled in on chain. They are masked, counted and printed, never passed over in silence. Every
other byte must be equal. Exit 0: equal. 1: different. 2: could not be compared.
"""
import hashlib
import json
import sys
import urllib.request
from pathlib import Path

CONTRACTS = {
    "AgoreumEscrowV2": "0xD057842849497Ec819143d0d44089f06c9cC31e2",
    "AgoreumX402OperatorV2": "0x417F493fB01747dd701720F6FC29043d58405a9C",
    # Version 1 keeps the orders paid before 1 January 2027 and takes no new ones.
    "AgoreumEscrow": "0x0D8eEA79e7C4C57FBe0c31581142Cb87e2C9E1C9",
    "AgoreumX402Operator": "0xd5bb254cB2dDa978B43aF3e14be453A49580Ae45",
}
CHAIN_ID = 8453


def ask(rpc, method, params):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    request = urllib.request.Request(rpc, data=body, headers={"Content-Type": "application/json", "User-Agent": "check-deployed"})
    with urllib.request.urlopen(request, timeout=60) as answer:
        return json.load(answer)["result"]


def main():
    rpc = sys.argv[1] if len(sys.argv) > 1 else "https://mainnet.base.org"
    different = False
    try:
        if int(ask(rpc, "eth_chainId", []), 16) != CHAIN_ID:
            print("that endpoint is not Base (chain 8453)")
            return 2
        for name, address in CONTRACTS.items():
            build = json.loads(Path(f"out/{name}.sol/{name}.json").read_text(encoding="utf-8"))["deployedBytecode"]
            ours = bytearray.fromhex(build["object"].removeprefix("0x"))
            theirs = bytearray.fromhex(ask(rpc, "eth_getCode", [address, "latest"]).removeprefix("0x"))
            print(f"{name} at {address}")
            if not theirs or len(ours) != len(theirs):
                print(f"  DIFFERENT: {len(ours)} bytes built, {len(theirs)} on chain")
                different = True
                continue
            digest, fixed = hashlib.sha256(theirs).hexdigest(), set()
            places = [p for group in build.get("immutableReferences", {}).values() for p in group]
            for place in places:
                start, end = place["start"], place["start"] + place["length"]
                fixed.add(theirs[start:end].hex())
                ours[start:end] = theirs[start:end] = bytes(place["length"])
            unequal = sum(a != b for a, b in zip(ours, theirs))
            different |= unequal > 0
            print(f"  {'DIFFERENT: ' + str(unequal) + ' bytes' if unequal else 'equal'}, {len(theirs)} bytes, sha256 on chain {digest}")
            print(f"  {len(places)} places filled by the constructor, {len(fixed)} values:")
            for value in sorted(fixed):
                print("    0x" + value)
    except FileNotFoundError as missing:
        print(f"{missing.filename} is missing: run `forge build` first")
        return 2
    except (OSError, KeyError, ValueError) as problem:
        print(f"could not ask {rpc}: {problem}")
        return 2
    return int(different)


if __name__ == "__main__":
    sys.exit(main())
