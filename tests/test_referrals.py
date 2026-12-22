import ipaddress

import httpx2
import pytest

from whodap import DNSClient, IPv4Client
from whodap.errors import BadStatusCode, MalformedQueryError, NotFoundError, RateLimitError


REGISTRY = "https://registry.example/domain/google.com"
REGISTRAR = "https://registrar.example/domain/google.com"
NEXT = "https://next.example/domain/google.com"


def domain_response(name="google.com", next_href=None):
    data = {"objectClassName": "domain", "ldhName": name}
    if next_href:
        data["links"] = [{"rel": "related", "href": next_href}]
    return httpx2.Response(200, json=data)


async def lookup(handler, asynchronous, client_type=DNSClient, target=("google", "com")):
    transport = httpx2.MockTransport(handler)
    if asynchronous:
        async with httpx2.AsyncClient(transport=transport) as http:
            client = client_type(http)
            return await client.aio_lookup(*target, auth_href=REGISTRY)
    with httpx2.Client(transport=transport) as http:
        client = client_type(http)
        return client.lookup(*target, auth_href=REGISTRY)


@pytest.mark.asyncio
@pytest.mark.parametrize("asynchronous", [False, True])
@pytest.mark.parametrize(
    "failure",
    [400, 404, 429, 500, "timeout", "connection", "html", "object", "list", "empty", "wrong_type"],
)
async def test_failed_referral_keeps_registry_answer(asynchronous, failure):
    def handler(request):
        if str(request.url) == REGISTRY:
            return domain_response(next_href=REGISTRAR)
        assert str(request.url) == REGISTRAR
        if isinstance(failure, int):
            return httpx2.Response(failure, json={})
        if failure == "timeout":
            raise httpx2.ReadTimeout("timeout", request=request)
        if failure == "connection":
            raise httpx2.ConnectError("connection", request=request)
        if failure == "html":
            return httpx2.Response(200, text="<html></html>")
        return httpx2.Response(
            200, json={"object": {}, "list": [], "empty": {"ldhName": ""}, "wrong_type": {"ldhName": 123}}[failure]
        )

    result = await lookup(handler, asynchronous)
    assert result.to_whois_dict()["domain_name"] == "google.com"


@pytest.mark.asyncio
@pytest.mark.parametrize("asynchronous", [False, True])
@pytest.mark.parametrize(
    ("failure", "error"),
    [(400, MalformedQueryError), (404, NotFoundError), (429, RateLimitError), (500, BadStatusCode), ("timeout", httpx2.ReadTimeout)],
)
async def test_initial_request_errors_still_propagate(asynchronous, failure, error):
    def handler(request):
        if failure == "timeout":
            raise httpx2.ReadTimeout("timeout", request=request)
        return httpx2.Response(failure, json={})

    with pytest.raises(error):
        await lookup(handler, asynchronous)


@pytest.mark.asyncio
@pytest.mark.parametrize("asynchronous", [False, True])
@pytest.mark.parametrize("last_fails", [False, True])
async def test_referral_uses_last_usable_response(asynchronous, last_fails):
    def handler(request):
        if str(request.url) == REGISTRY:
            return domain_response(next_href=REGISTRAR)
        if str(request.url) == REGISTRAR:
            return domain_response("registrar.example", NEXT)
        assert str(request.url) == NEXT
        return httpx2.Response(500) if last_fails else domain_response("next.example")

    result = await lookup(handler, asynchronous)
    assert result.ldhName == ("registrar.example" if last_fails else "next.example")


@pytest.mark.asyncio
@pytest.mark.parametrize("asynchronous", [False, True])
async def test_non_domain_referral_does_not_require_ldh_name(asynchronous):
    registry = "https://registry.example/ip/8.8.8.8"
    referral = "https://registrar.example/ip/8.8.8.8"

    def handler(request):
        if str(request.url) == registry:
            return httpx2.Response(200, json={"links": [{"rel": "related", "href": referral}]})
        assert str(request.url) == referral
        return httpx2.Response(200, json={"name": "REFERRED"})

    transport = httpx2.MockTransport(handler)
    if asynchronous:
        async with httpx2.AsyncClient(transport=transport) as http:
            client = IPv4Client(http)
            client.iana_ipv4_server_map = {ipaddress.IPv4Network("8.8.8.0/24"): "https://registry.example"}
            result = await client.aio_lookup("8.8.8.8")
    else:
        with httpx2.Client(transport=transport) as http:
            client = IPv4Client(http)
            client.iana_ipv4_server_map = {ipaddress.IPv4Network("8.8.8.0/24"): "https://registry.example"}
            result = client.lookup("8.8.8.8")
    assert result.name == "REFERRED"
