"""Control-plane checks for the loopback plugin, without external identity providers."""
import asyncio
import json

from core_control_e2e import http_req


async def verify_actions(port, auth):
    path = "/v1/endpoints"

    async def read(name="pending"):
        code, _, body = await asyncio.to_thread(http_req, port, "GET", path, auth)
        assert code == 200, body
        snap = json.loads(body)
        row = next(item for item in snap["endpoints"] if item["name"] == name)
        return row, dict(name=name, instance=snap["instance"], control_generation=snap["control_generation"],
                         network_revision=row.get("network_revision", 0))

    async def post(request, expected, headers=auth):
        body = request if isinstance(request, bytes) else json.dumps(request).encode()
        code, _, response = await asyncio.to_thread(http_req, port, "POST", path + "/action", {**headers, "Content-Type": "application/json"}, body)
        assert code == expected, (code, response)
        if expected == 202:
            assert json.loads(response) == {"accepted": True}

    basic, base = await read("basic")
    assert "actions" not in basic
    await post(dict(base, action="login"), 409)
    row, identity = await read()
    assert set(row["actions"]) == {"login", "logout", "reconnect", "cancel"}
    login = dict(identity, action="login")
    await post(login, 401, {})
    await post(dict(login, instance="stale"), 409)
    await post(dict(login, name="missing"), 404)
    await post(dict(login, network_revision=9), 409)
    await post(dict(login, action="unsupported"), 409)
    await post(dict(login, network_revision="-1"), 400)
    await post(dict(login, extra=True), 400)
    await post(json.dumps(login).encode()[:-1] + b',"action":"logout"}', 400)
    await post(login, 202)
    await post(login, 409)
    row, current = await read()
    assert row["state"] == "running" and current["network_revision"] == 1
    await post(dict(current, action="reconnect"), 202)
    row, current = await read()
    assert row["pending"]
    await post(dict(current, action="reconnect"), 409)
    await post(dict(current, action="cancel"), 202)
    row, current = await read()
    assert "pending" not in row
    await post(dict(current, action="logout"), 202)
    row, current = await read()
    assert row["needs_login"] and "addresses" not in row
    await post(dict(current, action="login"), 202)
    row, current = await read()
    assert current["network_revision"] == 2
    await post(dict(current, action="logout", network_revision=1), 409)
    assert (await read("mesh"))[1]["network_revision"] == 1
    # Leave work pending. The fixture verifies stop-before-release on shutdown.
    await post(dict(current, action="reconnect"), 202)
