"""Shared read-only HTTPS/WS recorder. Never save headers or response bodies."""

import hashlib
import json
import os
from pathlib import Path

OUT = Path(os.environ["OSM_WIRE_OUT"])
HOST = os.environ["OSM_WIRE_HOST"]


def save(name, data):
    # The parent is private too; raw bodies can contain unmasked secrets.
    fd = os.open(OUT / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as target:
        target.write(data)


def record(flow, raw, decoded, transport):
    name = f"{flow.id}-{transport}"
    if transport == "websocket":
        name += f"-{len(flow.websocket.messages)}"
    save(name + ".bin", raw)
    save(name + ".body.json", decoded)
    metadata = {
        "id": name,
        "host": flow.request.host,
        "path": flow.request.path.split("?", 1)[0],
        "transport": transport,
        "bytes": len(raw),
        "sha256": hashlib.sha256(raw).hexdigest(),
    }
    save(name + ".request.json", json.dumps(metadata).encode())
    return metadata


def running():
    save("ready.json", b"{}")


def request(flow):
    if flow.request.host != HOST or not flow.request.raw_content:
        return
    # get_content decodes HTTP compression (including Codex's zstd) without
    # assigning to the request. The exact compressed bytes are retained too.
    metadata = record(flow, flow.request.raw_content, flow.request.content, "http")
    flow.metadata["osm_wire"] = metadata


def responseheaders(flow):
    # Do not buffer SSE completions or save provider response contents.
    flow.response.stream = True
    metadata = flow.metadata.get("osm_wire")
    if metadata:
        save(metadata["id"] + ".response.json", json.dumps({
            "status": flow.response.status_code,
            "requestUnchanged": hashlib.sha256(flow.request.raw_content).hexdigest() == metadata["sha256"],
        }).encode())


def websocket_message(flow):
    if flow.request.host != HOST:
        return
    message = flow.websocket.messages[-1]
    if message.from_client:
        record(flow, message.content, message.content, "websocket")
