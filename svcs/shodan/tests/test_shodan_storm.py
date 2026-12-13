"""Pytests for the slib.shodan Storm package (commands, modules, modeling, and perms)."""

import base64
import copy
import hashlib
import pathlib
import time
from unittest import mock

import aiohttp.web
import synapse.exc as s_exc
import synapse.tests.utils as s_tests
from stormlibpp.testing import assertMainHelp, assertVersionsMatch

from shodansvc import __version__, norm
from shodansvc.defs import PKGDEFS, SVC_GUID, SVC_NAME

from .fakeshodan import (
    FAVICON_B64,
    FAVICON_HASH,
    HISTORY_IP,
    HOST_8888,
    HOST_SSH,
    HTTP_IP,
    HTTP_REDIRECT_BODY,
    HTTP_ROBOTS,
    HTTP_SECURITYTXT,
    HTTP_SITEMAP,
    SCANME_HTML,
    SCANME_HTML_HASH,
    SSH_KEY_B64,
    shodanSvc,
)

CMDS = tuple(cmd["name"] for cmd in PKGDEFS[0]["commands"])
MODS = tuple(mod["name"] for mod in PKGDEFS[0]["modules"])

USER_PERM = ("slib", "shodan", "user")


async def nodeset(core, query):
    """Return the set of (form, repr) for the nodes a query lifts."""
    return {(node.form.name, node.repr()) for node in await core.nodes(query)}


class TestShodanStormPkg(s_tests.SynTest):
    """The package loads and the service registers with the Cortex."""

    def test_versions_match(self):
        # The version lives in pyproject.toml (the image tag), __init__.py, the package yaml,
        # and the service's uv.lock entry.
        assert assertVersionsMatch(pathlib.Path(__file__).parents[1]) == __version__

    def test_synapse_version(self):
        # SHODAN-02: vaults, $lib.gen.vulnByCve, inet:http:response:header, and the Synapse the
        # service is built and tested with (2.256.0) need a recent 2.x.
        assert PKGDEFS[0]["synapse_version"] == ">=2.256.0,<3.0.0"
        assert "synapse_minversion" not in PKGDEFS[0]

    def test_readmes_match(self):
        # The package's README (shown in the Cortex) is a copy of the service's README.
        svcdir = pathlib.Path(__file__).parents[1]
        pkgreadme = svcdir / "src" / "shodansvc" / "pkgproto" / "README.md"
        assert pkgreadme.read_text() == (svcdir / "README.md").read_text(), (
            "Copy README.md to src/shodansvc/pkgproto/README.md"
        )

    def test_readme_names_every_command(self):
        readme = (pathlib.Path(__file__).parents[1] / "README.md").read_text()
        missing = [cmd for cmd in CMDS if f"`{cmd}`" not in readme]
        assert not missing, f"README.md doesn't name these commands: {missing}"

    def test_main_help(self):
        assertMainHelp("shodansvc")

    async def test_api_unexpected_error(self):
        # An error that isn't a ShodanApiError reaches Storm as status=False, not as a raw
        # exception, for both plain calls and generators.
        async with shodanSvc(self) as (core, svc, fake):

            async def boom(*args, **kwargs):
                raise RuntimeError("boom")

            async def boomGenr(*args, **kwargs):
                raise RuntimeError("boom")
                yield  # pragma: no cover

            svc.host = boom
            svc.stream = boomGenr
            mesg = {"status": False, "mesg": "Unexpected error: RuntimeError: boom", "data": None}
            async with svc.getLocalProxy() as prox:
                with self.getLoggerStream("stormlibpp.svc") as stream:
                    retn = await prox.host("1.2.3.4")
                stream.seek(0)
                assert "Unexpected error in ShodanCellApi.host" in stream.read()
                self.eq(mesg, retn)
                self.eq([mesg], [i async for i in prox.stream("banners", limit=1)])

    async def test_pkg(self):
        assert len(CMDS) == 33

        async with shodanSvc(self) as (core, svc, fake):
            msgs = await core.stormlist("service.list")
            self.stormIsInPrint(f"true (svc) ({SVC_NAME} @ {__version__})", msgs)

            for cmd in CMDS:
                assert cmd in core.stormcmds, cmd

            for cdef in PKGDEFS[0]["commands"]:
                # The "forms" key is deprecated and removed in Synapse 3.0.0, use "cmdinputs".
                assert "forms" not in cdef, cdef["name"]
                for cmdinput in cdef.get("cmdinputs", ()):
                    assert core.model.form(cmdinput["form"]) is not None, (cdef["name"], cmdinput)

            for mod in MODS:
                msgs = await core.stormlist(f"$mod = $lib.import({mod})")
                self.stormHasNoErr(msgs)

            # The service add event creates the meta:source and default tag settings.
            assert len(await core.nodes(f"meta:source={SVC_GUID}")) == 1
            msgs = await core.stormlist("slib.shodan.admin.tags")
            self.stormIsInPrint("enabled=true prefix=rep.shodan", msgs)


class TestShodanStormHost(s_tests.SynTest):
    async def test_host(self):
        async with shodanSvc(self) as (core, svc, fake):
            msgs = await core.stormlist("slib.shodan.host --ip 8.8.8.8 --yield")
            self.stormHasNoErr(msgs)

            nodes = await core.nodes("inet:ipv4=8.8.8.8")
            assert len(nodes) == 1
            ip = nodes[0]
            assert ip.get("asn") == 15169
            assert ip.get("loc") == "us"
            assert ip.get("latlong") == (37.4056, -122.0775)
            for tag in ("rep.shodan.cloud", "rep.shodan.honeypot"):
                assert tag in ip.tags

            assert await nodeset(core, "inet:ipv4=8.8.8.8 -> inet:server") == {
                ("inet:server", "tcp://8.8.8.8:443"),
                ("inet:server", "udp://8.8.8.8:53"),
            }
            assert len(await core.nodes("inet:server=tcp://8.8.8.8:443 +#rep.shodan.cdn")) == 1
            assert len(await core.nodes("inet:server -> inet:banner")) == 2
            assert len(await core.nodes("inet:asn=15169 :owner -> ou:org +:name='google llc'")) == 1

            # HTTP response headers, without the Date header, and the page's title are referenced
            # by the banner.
            nodes = await core.nodes("inet:server=tcp://8.8.8.8:443 -> inet:banner -(refs)> *")
            assert {n.ndef for n in nodes} == {
                ("inet:http:response:header", ("server", "nginx")),
                ("inet:http:response:header", ("content-type", "text/html")),
                ("it:dev:str", "Google DNS"),
            }
            assert len(await core.nodes("inet:http:response:header:name=date")) == 0
            nodes = await core.nodes("inet:http:response:header=(server, nginx)")
            assert nodes[0].get(".seen") is not None
            query = f"meta:source={SVC_GUID} -(seen)> inet:http:response:header"
            assert len(await core.nodes(query)) == 2
            # SHODAN-05: Shodan's hostnames are reverse DNS names, never forward A records.
            assert len(await core.nodes("inet:dns:rev=(8.8.8.8, dns.google)")) == 1
            assert len(await core.nodes("inet:dns:a")) == 0

            nodes = await core.nodes(
                "inet:server=tcp://8.8.8.8:443 -(uses)> it:prod:softver +:name"
            )
            assert len(nodes) == 1
            assert nodes[0].get("cpe") == "cpe:2.3:a:f5:nginx:1.25.3:*:*:*:*:*:*:*"
            assert nodes[0].get("vers") == "1.25.3"
            # The banner's product/version aren't applied to its other CPEs.
            nodes = await core.nodes(
                "it:prod:softver:cpe='cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*'"
            )
            assert len(nodes) == 1
            assert nodes[0].get("name") is None and nodes[0].get("vers") is None

            nodes = await core.nodes(
                "inet:tls:servercert:server=tcp://8.8.8.8:443 -> crypto:x509:cert"
            )
            assert len(nodes) == 1
            assert nodes[0].get("sha256") == "a" * 64
            assert nodes[0].get("identities:fqdns") == ("dns.google",)

            vulnerable = await core.nodes("risk:vulnerable")
            assert {n.get("node") for n in vulnerable} == {
                ("inet:ipv4", 134744072),
                ("inet:server", "tcp://8.8.8.8:443"),
            }
            nodes = await core.nodes("risk:vuln:cve=cve-2021-44228")
            assert len(nodes) == 1
            assert nodes[0].get("desc") == "Log4Shell"

            # Everything is linked back to the service's meta:source.
            assert len(await core.nodes(f"meta:source={SVC_GUID} -(seen)> inet:ipv4")) == 1
            assert len(await core.nodes(f"meta:source={SVC_GUID} -(seen)> inet:server")) == 2
            # SHODAN-10: including the ASN, its owner, the software, and the vulns.
            for form, count in (
                ("inet:asn", 1),
                ("ou:org", 1),
                ("it:prod:softver", 2),
                ("risk:vuln", 1),
            ):
                assert len(await core.nodes(f"meta:source={SVC_GUID} -(seen)> {form}")) == count, (
                    form
                )
            assert (await core.nodes("inet:asn=15169"))[0].get(".seen") is not None

            # Running it again doesn't duplicate guid nodes.
            await core.nodes("slib.shodan.host --ip 8.8.8.8")
            assert len(await core.nodes("risk:vulnerable")) == 2
            assert len(await core.nodes("crypto:x509:cert")) == 1
            assert len(await core.nodes("it:prod:softver")) == 2
            assert len(await core.nodes("inet:http:response:header")) == 2
            assert len(await core.nodes("inet:http:request")) == 1

    async def test_host_pipeline(self):
        async with shodanSvc(self) as (core, svc, fake):
            await core.nodes("[ inet:ipv4=8.8.8.8 inet:fqdn=vertex.link ]")

            # Inbound nodes pass through without --yield.
            msgs = await core.stormlist(
                "inet:ipv4=8.8.8.8 inet:fqdn=vertex.link | slib.shodan.host"
            )
            self.stormIsInWarn("inet:fqdn is not supported", msgs)
            nodes = [m[1][0][0] for m in msgs if m[0] == "node"]
            assert nodes == ["inet:ipv4"]
            assert fake.last()["query"]["history"] == "false"

            await core.nodes("inet:ipv4=8.8.8.8 | slib.shodan.host --history --minify")
            assert fake.last()["query"]["history"] == "true"
            assert fake.last()["query"]["minify"] == "true"

    async def test_host_unsupported_node(self):
        # An unsupported inbound node only warns: it isn't sent to Shodan and doesn't stop the others.
        async with shodanSvc(self) as (core, svc, fake):
            await core.nodes("[ inet:ipv4=8.8.8.8 inet:fqdn=vertex.link ]")
            msgs = await core.stormlist(
                "inet:fqdn=vertex.link inet:ipv4=8.8.8.8 | slib.shodan.host --yield"
            )
            self.stormHasNoErr(msgs)
            self.stormIsInWarn("inet:fqdn is not supported", msgs)
            paths = [r["path"] for r in fake.requests]
            assert "/api/shodan/host/vertex.link" not in paths
            assert "/api/shodan/host/8.8.8.8" in paths
            assert [m[1][0][0] for m in msgs if m[0] == "node"] == ["inet:ipv4"]

    async def test_host_errors(self):
        async with shodanSvc(self) as (core, svc, fake):
            msgs = await core.stormlist("slib.shodan.host --ip 10.0.0.1 --yield")
            self.stormIsInWarn("Host lookup of 10.0.0.1 failed: No information available", msgs)
            assert not [m for m in msgs if m[0] == "node"]

    async def test_host_internetdb(self):
        async with shodanSvc(self) as (core, svc, fake):
            msgs = await core.stormlist("slib.shodan.host --ip 1.1.1.1 --internetdb --yield")
            self.stormHasNoErr(msgs)
            assert fake.last()["path"] == "/internetdb/1.1.1.1"

            nodes = await core.nodes("inet:ipv4=1.1.1.1")
            assert "rep.shodan.cdn" in nodes[0].tags
            # SHODAN-04: InternetDB ports have no transport, so it's guessed: 53 (a standard UDP
            # port) is UDP, 80 TCP.
            assert await nodeset(core, "inet:ipv4=1.1.1.1 -> inet:server") == {
                ("inet:server", "tcp://1.1.1.1:80"),
                ("inet:server", "udp://1.1.1.1:53"),
            }
            assert len(await core.nodes("inet:ipv4=1.1.1.1 -(uses)> it:prod:softver")) == 1
            assert len(await core.nodes("inet:dns:rev=(1.1.1.1, one.one.one.one)")) == 1
            assert len(await core.nodes("inet:dns:a")) == 0
            assert len(await core.nodes("risk:vulnerable:node=(inet:ipv4, 1.1.1.1)")) == 1

    async def test_host_minify(self):
        # SHODAN-04: a minified lookup only has bare ports, so the transport is guessed: the
        # standard UDP ports are UDP, the others TCP.
        async with shodanSvc(self) as (core, svc, fake):
            minified = {"ip_str": "8.8.8.8", "ports": [53, 123, 443], "hostnames": ["dns.google"]}
            fake.routes[("GET", "/api/shodan/host/8.8.8.8")] = (200, minified)
            msgs = await core.stormlist("slib.shodan.host --ip 8.8.8.8 --minify")
            self.stormHasNoWarnErr(msgs)
            assert await nodeset(core, "inet:server") == {
                ("inet:server", "tcp://8.8.8.8:443"),
                ("inet:server", "udp://8.8.8.8:53"),
                ("inet:server", "udp://8.8.8.8:123"),
            }
            assert len(await core.nodes("inet:dns:rev=(8.8.8.8, dns.google)")) == 1

    async def test_host_tls_fingerprints(self):
        # SHODAN-14: a TLS banner's JARM and JA3S are modeled, an all-zero JARM (no answer) isn't.
        async with shodanSvc(self) as (core, svc, fake):
            jarm = "29d29d00029d29d00041d41d0000005ef3b1d2b3dba6f6c3a4d3e7c8f1a2b3c"[:62]
            host = copy.deepcopy(HOST_8888)
            host["data"][0]["ssl"]["jarm"] = jarm.upper()
            host["data"][0]["ssl"]["ja3s"] = "ec74a5c51106f0419184d0dd08fb05bc"
            fake.routes[("GET", "/api/shodan/host/8.8.8.8")] = (200, host)
            msgs = await core.stormlist("slib.shodan.host --ip 8.8.8.8")
            self.stormHasNoErr(msgs)
            nodes = await core.nodes("inet:server=tcp://8.8.8.8:443 -> inet:ssl:jarmsample")
            assert [n.get("jarmhash") for n in nodes] == [jarm]
            nodes = await core.nodes("inet:server=tcp://8.8.8.8:443 -> inet:tls:ja3s:sample")
            assert [n.get("ja3s") for n in nodes] == ["ec74a5c51106f0419184d0dd08fb05bc"]
            assert (
                len(await core.nodes(f"meta:source={SVC_GUID} -(seen)> inet:ssl:jarmsample")) == 1
            )

            host["data"][0]["ssl"]["jarm"] = "0" * 62
            host["data"][0]["ssl"]["ja3s"] = None
            host["data"][0]["ip_str"] = host["ip_str"] = "8.8.4.4"
            fake.routes[("GET", "/api/shodan/host/8.8.4.4")] = (200, host)
            await core.nodes("slib.shodan.host --ip 8.8.4.4")
            assert not await core.nodes("inet:server=tcp://8.8.4.4:443 -> inet:ssl:jarmsample")
            assert not await core.nodes("inet:server=tcp://8.8.4.4:443 -> inet:tls:ja3s:sample")

    async def test_host_no_key_falls_back(self):
        async with shodanSvc(self, apikey=None) as (core, svc, fake):
            msgs = await core.stormlist("slib.shodan.host --ip 1.1.1.1 --yield")
            self.stormIsInWarn("falling back to InternetDB", msgs)
            assert fake.last()["path"] == "/internetdb/1.1.1.1"
            assert len([m for m in msgs if m[0] == "node"]) == 1

    async def test_tags_disabled(self):
        async with shodanSvc(self) as (core, svc, fake):
            await core.nodes("slib.shodan.admin.tags --disable")
            await core.nodes("slib.shodan.host --ip 8.8.8.8")
            assert not (await core.nodes("inet:ipv4=8.8.8.8"))[0].tags

            await core.nodes("slib.shodan.admin.tags --enable --prefix my.shodan")
            await core.nodes("slib.shodan.host --ip 8.8.8.8")
            assert "my.shodan.cloud" in (await core.nodes("inet:ipv4=8.8.8.8"))[0].tags

    async def test_host_ipv4_creates_no_ipv6(self):
        async with shodanSvc(self) as (core, svc, fake):
            msgs = await core.stormlist("slib.shodan.host --ip 8.8.8.8")
            self.stormHasNoErr(msgs)

            # Synapse also parses "8.8.8.8" as inet:ipv6=::ffff:8.8.8.8, which must not be made.
            assert len(await core.nodes("inet:ipv4=8.8.8.8")) == 1
            assert len(await core.nodes("inet:ipv6")) == 0

    async def test_isipv6(self):
        async with shodanSvc(self) as (core, svc, fake):
            q = "$util = $lib.import(slib.shodan.util) return($util.isIpv6($ip))"
            for ip, expected in (
                ("8.8.8.8", False),
                (134744072, False),
                ("2001:4860:4860::8888", True),
                ("::ffff:8.8.8.8", True),
            ):
                assert await core.callStorm(q, opts={"vars": {"ip": ip}}) is expected, ip

            model = "$model = $lib.import(slib.shodan.model)"
            await core.nodes(f"{model} $model.ipNode(8.8.8.8)")
            await core.nodes(f"{model} $model.dnsNode(vertex.link, 8.8.8.8)")
            await core.nodes(f"{model} $model.revNode(8.8.8.8, vertex.link)")
            await core.nodes(f"{model} $model.serverNode(8.8.8.8, (80))")
            assert len(await core.nodes("inet:ipv4=8.8.8.8")) == 1
            assert len(await core.nodes("inet:dns:a=(vertex.link, 8.8.8.8)")) == 1
            assert len(await core.nodes("inet:server=tcp://8.8.8.8:80")) == 1
            assert len(await core.nodes("inet:ipv6")) == 0
            assert len(await core.nodes("inet:dns:aaaa")) == 0
            assert len(await core.nodes("inet:dns:rev=(8.8.8.8, vertex.link)")) == 1
            await core.nodes(f"{model} $model.revNode(2001:db8::1, v6.vertex.link)")
            assert len(await core.nodes("inet:dns:rev6=(2001:db8::1, v6.vertex.link)")) == 1


class TestShodanStormHttp(s_tests.SynTest):
    SERVER = f"tcp://{HTTP_IP}:8080"
    HTML_SHA256 = hashlib.sha256(SCANME_HTML.encode()).hexdigest()
    FAVICON = base64.b64decode(FAVICON_B64)
    FAVICON_SHA256 = hashlib.sha256(FAVICON).hexdigest()

    async def test_http_request(self):
        async with shodanSvc(self) as (core, svc, fake):
            msgs = await core.stormlist(f"slib.shodan.host --ip {HTTP_IP}")
            self.stormHasNoErr(msgs)

            # The final response, with the page as its body.
            reqs = await core.nodes(
                f"inet:server={self.SERVER} -> inet:http:request +:response:code=200"
            )
            assert len(reqs) == 1
            req = reqs[0]
            assert req.get("url") == "http://www.example.com:8080/"
            assert req.get("path") == "/"
            assert req.get("header:host") == "www.example.com"
            assert req.get("response:reason") == "OK"
            assert req.repr("time") == "2026/10/30 17:18:58.000"
            assert req.get("response:headers") == (
                ("server", "Apache/2.4.7 (Ubuntu)"),
                ("content-type", "text/html; charset=utf-8"),
            )
            assert req.get("response:body") == f"sha256:{self.HTML_SHA256}"
            assert req.get(".seen") is not None
            assert len(await core.nodes(f"iden {req.iden()} <(seen)- meta:source={SVC_GUID}")) == 1

            # The title is referenced by the request and the banner.
            assert await nodeset(core, f"iden {req.iden()} -(refs)> it:dev:str") == {
                ("it:dev:str", "Go ahead and ScanMe!")
            }
            q = f"inet:server={self.SERVER} -> inet:banner -(refs)> it:dev:str"
            assert await nodeset(core, q) == {("it:dev:str", "Go ahead and ScanMe!")}

            # The files and folders in the open directory the page lists.
            listed = {
                ("inet:url", "http://www.example.com:8080/linpeas.sh"),
                ("inet:url", "http://www.example.com:8080/tools/"),
                ("inet:url", "http://www.example.com:8080/notes%20%231.txt"),
            }
            assert await nodeset(core, f"iden {req.iden()} -(refs)> inet:url") == listed
            q = "inet:url:path=/linpeas.sh <(refs)- inet:http:request :server -> inet:server"
            assert await nodeset(core, q) == {("inet:server", self.SERVER)}
            for node in await core.nodes(f"iden {req.iden()} -(refs)> inet:url"):
                assert node.get(".seen") is not None
                assert (
                    len(await core.nodes(f"iden {node.iden()} <(seen)- meta:source={SVC_GUID}"))
                    == 1
                )

            # The redirect Shodan followed to get there, with its own body.
            hops = await core.nodes(
                f"inet:server={self.SERVER} -> inet:http:request +:response:code=301"
            )
            assert len(hops) == 1
            hop = hops[0]
            assert hop.get("url") == f"http://{HTTP_IP}:8080/"
            assert hop.get("header:host") is None
            assert hop.get("response:reason") == "Moved Permanently"
            assert ("location", "http://www.example.com:8080/") in hop.get("response:headers")
            redirect = hashlib.sha256(HTTP_REDIRECT_BODY.encode()).hexdigest()
            assert hop.get("response:body") == f"sha256:{redirect}"
            assert not await core.nodes(f"iden {hop.iden()} -(refs)> *")

            # The other server returned no page: no body or title, and its favicon is elsewhere.
            other = await core.nodes(f"inet:server=tcp://{HTTP_IP}:80 -> inet:http:request")
            assert len(other) == 1
            assert other[0].get("url") == f"http://{HTTP_IP}/"
            assert other[0].get("response:code") == 404
            assert other[0].get("response:body") is None
            assert not await core.nodes(f"iden {other[0].iden()} -(refs)> *")

            # Modeling it again doesn't make more requests.
            await core.nodes(f"slib.shodan.host --ip {HTTP_IP}")
            assert len(await core.nodes("inet:http:request")) == 3
            assert len(await core.nodes("it:dev:str='Go ahead and ScanMe!' <(refs)- *")) == 2

    async def test_http_listing_bad_url(self):
        # A listed URL Synapse can't parse is skipped, the rest are still modeled.
        async with shodanSvc(self) as (core, svc, fake):
            http = {
                "url": "http://1.2.3.4/",
                "path": "/",
                "headers": [],
                "files": [],
                "redirects": [],
                "listing": ["not a url", "http://1.2.3.4/a.sh"],
            }
            q = "$m = $lib.import(slib.shodan.model) $srv = $m.serverNode(1.2.3.4, (80)) $m.httpNodes($srv, $lib.null, $http)"
            msgs = await core.stormlist(q, opts={"vars": {"http": http}})
            self.stormHasNoErr(msgs)
            assert await nodeset(core, "inet:http:request -(refs)> *") == {
                ("inet:url", "http://1.2.3.4/a.sh")
            }

    async def test_http_files(self):
        async with shodanSvc(self) as (core, svc, fake):
            msgs = await core.stormlist(f"slib.shodan.host --ip {HTTP_IP}")
            self.stormHasNoErr(msgs)

            expected = {
                SCANME_HTML.encode(): ("text/html", None, "http://www.example.com:8080/"),
                HTTP_ROBOTS.encode(): (
                    "text/plain",
                    "robots.txt",
                    "http://www.example.com:8080/robots.txt",
                ),
                HTTP_SECURITYTXT.encode(): (
                    "text/plain",
                    "security.txt",
                    "http://www.example.com:8080/.well-known/security.txt",
                ),
                HTTP_SITEMAP.encode(): (
                    "application/xml",
                    "sitemap.xml",
                    "http://www.example.com:8080/sitemap.xml",
                ),
                self.FAVICON: (
                    "image/png",
                    "tiny-eyeicon.png",
                    "http://www.example.com:8080/shared/images/tiny-eyeicon.png",
                ),
                HTTP_REDIRECT_BODY.encode(): ("text/html", None, f"http://{HTTP_IP}:8080/"),
            }

            # Every file the server returned is an inet:servfile, the hash of the page among them.
            files = await core.nodes(f"inet:server={self.SERVER} -> inet:servfile -> file:bytes")
            assert {f.get("sha256") for f in files} == {
                hashlib.sha256(b).hexdigest() for b in expected
            }
            for byts, (mime, name, url) in expected.items():
                sha256 = hashlib.sha256(byts).hexdigest()
                file = (await core.nodes(f"file:bytes=sha256:{sha256}"))[0]
                assert file.get("size") == len(byts)
                assert file.get("md5") == hashlib.md5(byts).hexdigest()
                assert file.get("sha1") == hashlib.sha1(byts).hexdigest()
                assert file.get("sha512") == hashlib.sha512(byts).hexdigest()
                assert file.get("mime") == mime
                assert file.get("name") == name
                assert "rep.shodan.banner" in file.tags
                # The bytes are in the Axon, so the file can be searched for by Shodan's hashes.
                assert b"".join([b async for b in core.axon.get(bytes.fromhex(sha256))]) == byts
                # And the URL it came from hosts it (the favicon is on another server's URL too).
                urlfile = ("inet:urlfile", (url, f"sha256:{sha256}"))
                assert urlfile in await nodeset(core, f"file:bytes=sha256:{sha256} -> inet:urlfile")

            for form in ("inet:servfile", "inet:urlfile"):
                for node in await core.nodes(form):
                    assert "rep.shodan.banner" in node.tags
                    assert node.get(".seen") is not None
                    assert (
                        len(await core.nodes(f"iden {node.iden()} <(seen)- meta:source={SVC_GUID}"))
                        == 1
                    )

            # Shodan's html_hash and favicon hash of the files match theirs.
            msgs = await core.stormlist(f"file:bytes=sha256:{self.HTML_SHA256} | slib.shodan.hash")
            self.stormIsInPrint(f"http.html_hash:{SCANME_HTML_HASH}", msgs)
            msgs = await core.stormlist(
                f"file:bytes=sha256:{self.FAVICON_SHA256} | slib.shodan.hash"
            )
            self.stormIsInPrint(f"http.favicon.hash:{FAVICON_HASH}", msgs)

            # A favicon on another server is only an inet:urlfile, the port 80 server didn't return it.
            assert not await core.nodes(f"inet:server=tcp://{HTTP_IP}:80 -> inet:servfile")
            assert await nodeset(
                core, f"file:bytes=sha256:{self.FAVICON_SHA256} -> inet:urlfile :url -> inet:url"
            ) == {
                ("inet:url", "http://www.example.com:8080/shared/images/tiny-eyeicon.png"),
                ("inet:url", "https://cdn.example.net/favicon.ico"),
            }

    async def test_http_axon(self):
        async with shodanSvc(self) as (core, svc, fake):

            async def boom(*args, **kwargs):
                raise s_exc.SynErr(mesg="the axon is down")

            await core.getAxon()
            with mock.patch.object(core.axon, "has", boom):
                msgs = await core.stormlist(f"slib.shodan.host --ip {HTTP_IP}")
            self.stormHasNoErr(msgs)
            self.stormIsInWarn(
                f"Unable to save the HTTP html file {self.HTML_SHA256} to the Axon: the axon is down",
                msgs,
            )
            # The nodes are still made.
            assert len(await core.nodes(f"inet:server={self.SERVER} -> inet:servfile")) == 6

            # Without axon.upload the bytes aren't saved, but the files are still modeled.
            await core.nodes(
                "inet:http:request file:bytes inet:servfile inet:urlfile | delnode --force"
            )
            user = await core.auth.addUser("user")
            await user.addRule((True, ("node",)))
            await user.addRule((True, ("slib", "shodan", "user")))
            msgs = await core.stormlist(
                f"slib.shodan.host --ip {HTTP_IP}", opts={"user": user.iden}
            )
            self.stormHasNoErr(msgs)
            assert len(await core.nodes(f"inet:server={self.SERVER} -> inet:servfile")) == 6
            assert not await core.axon.has(bytes.fromhex(self.HTML_SHA256))

    async def test_http_tag_prefix(self):
        async with shodanSvc(self) as (core, svc, fake):
            await core.nodes("slib.shodan.admin.tags --disable")
            await core.nodes(f"slib.shodan.host --ip {HTTP_IP}")
            for form in ("file:bytes", "inet:servfile", "inet:urlfile"):
                nodes = await core.nodes(form)
                assert nodes and not any(n.tags for n in nodes), form


class TestShodanStormSsh(s_tests.SynTest):
    SSH_TEXT = f"ssh-rsa {''.join(SSH_KEY_B64.split())}\n"
    SSH_SHA256 = hashlib.sha256(SSH_TEXT.encode()).hexdigest()
    SERVER = "tcp://45.33.32.156:22"

    async def test_ssh_key_servfile(self):
        async with shodanSvc(self) as (core, svc, fake):
            msgs = await core.stormlist("slib.shodan.host --ip 45.33.32.156")
            self.stormHasNoErr(msgs)

            nodes = await core.nodes(f"inet:server={self.SERVER} -> inet:servfile -> file:bytes")
            assert len(nodes) == 1
            file = nodes[0]
            byts = self.SSH_TEXT.encode()
            assert file.ndef[1] == f"sha256:{self.SSH_SHA256}"
            assert file.get("size") == len(byts)
            assert file.get("md5") == hashlib.md5(byts).hexdigest()
            assert file.get("sha1") == hashlib.sha1(byts).hexdigest()
            assert file.get("sha512") == hashlib.sha512(byts).hexdigest()
            assert file.get("mime") == "text/plain"

            # The key file is saved in the Axon, exactly as it would be on disk.
            assert await core.axon.get(bytes.fromhex(self.SSH_SHA256)).__anext__() == byts

            servfile = (await core.nodes("inet:servfile"))[0]
            assert servfile.get(".seen") is not None
            for node in (file, servfile):
                assert (
                    len(await core.nodes(f"iden {node.iden()} <(seen)- meta:source +:name=shodan"))
                    == 1
                )

            # Both are tagged as extracted from a Shodan banner.
            for node in (file, servfile):
                assert "rep.shodan.banner" in node.tags

            # Nothing is stored on the banner, its hash is always calculated from the text.
            banner = (await core.nodes(f"inet:server={self.SERVER} -> inet:banner"))[0]
            assert banner.get("text") == HOST_SSH["data"][0]["data"]
            assert not [d async for d in banner.iterData()]

    async def test_ssh_key_tag_prefix(self):
        async with shodanSvc(self) as (core, svc, fake):
            await core.nodes("slib.shodan.admin.tags --enable --prefix my.shodan")
            await core.nodes("slib.shodan.host --ip 45.33.32.156")
            assert len(await core.nodes("file:bytes#my.shodan.banner")) == 1
            assert len(await core.nodes("inet:servfile#my.shodan.banner")) == 1

            await core.nodes("slib.shodan.admin.tags --disable")
            await core.nodes("file:bytes inet:servfile | [ -#my ]")
            await core.nodes("slib.shodan.host --ip 45.33.32.156")
            assert not (await core.nodes("file:bytes"))[0].tags
            assert not (await core.nodes("inet:servfile"))[0].tags

    async def test_ssh_key_axon_error(self):
        async with shodanSvc(self) as (core, svc, fake):

            async def boom(*args, **kwargs):
                raise s_exc.SynErr(mesg="the axon is down")

            await core.getAxon()
            with mock.patch.object(core.axon, "has", boom):
                msgs = await core.stormlist("slib.shodan.host --ip 45.33.32.156")
            self.stormHasNoErr(msgs)
            self.stormIsInWarn(
                f"Unable to save the SSH key {self.SSH_SHA256} to the Axon: the axon is down", msgs
            )
            # The nodes are still made.
            assert (
                len(await core.nodes(f"file:bytes=sha256:{self.SSH_SHA256} -> inet:servfile")) == 1
            )

    async def test_ssh_key_no_axon_perm(self):
        async with shodanSvc(self) as (core, svc, fake):
            user = await core.auth.addUser("user")
            await user.addRule((True, ("node",)))
            await user.addRule((True, ("slib", "shodan", "user")))

            msgs = await core.stormlist(
                "slib.shodan.host --ip 45.33.32.156", opts={"user": user.iden}
            )
            self.stormHasNoErr(msgs)

            # Without axon.upload the bytes aren't saved, but the file:bytes is still modeled.
            assert (
                len(await core.nodes(f"file:bytes=sha256:{self.SSH_SHA256} -> inet:servfile")) == 1
            )
            assert not await core.axon.has(bytes.fromhex(self.SSH_SHA256))

    async def test_banner_hash(self):
        async with shodanSvc(self) as (core, svc, fake):
            await core.nodes("slib.shodan.host --ip 45.33.32.156")
            shodanhash = HOST_SSH["data"][0]["hash"]

            q = "$shodan = $lib.import(slib.shodan.lib) return($shodan.bannerHash($valu))"
            assert await core.callStorm(q, opts={"vars": {"valu": "foo"}}) == -156908512

            q = "$shodan = $lib.import(slib.shodan.lib) inet:banner return($shodan.bannerHash($node))"
            assert await core.callStorm(q) == shodanhash

            # Banners from other sources get the hash calculated from their text.
            q = """
                $shodan = $lib.import(slib.shodan.lib)
                [ inet:banner=(tcp://1.2.3.4:22, $text) ]
                return($shodan.bannerHash($node))
            """
            text = HOST_SSH["data"][0]["data"]
            assert await core.callStorm(q, opts={"vars": {"text": text}}) == shodanhash

            # Long banners aren't truncated, so the hash of the node still matches Shodan's.
            longtext = "HTTP/1.1 200 OK\r\n" + "X-Pad: " + "a" * 50_000 + "\r\n\r\n"
            fake.routes[("GET", "/api/shodan/host/192.0.2.10")] = (
                200,
                {
                    "ip_str": "192.0.2.10",
                    "data": [
                        {
                            "ip_str": "192.0.2.10",
                            "port": 80,
                            "data": longtext,
                            "hash": norm.bannerHash(longtext),
                        }
                    ],
                },
            )
            await core.nodes("slib.shodan.host --ip 192.0.2.10")
            q = """
                $shodan = $lib.import(slib.shodan.lib)
                inet:server=tcp://192.0.2.10:80 -> inet:banner
                return($shodan.bannerHash($node))
            """
            assert await core.callStorm(q) == norm.bannerHash(longtext)

            q = "$shodan = $lib.import(slib.shodan.lib) [ inet:fqdn=vertex.link ] return($shodan.bannerHash($node))"
            msgs = await core.stormlist(q)
            self.stormIsInWarn("Only inet:banner nodes have a banner hash", msgs)

    async def test_hash_cmd(self):
        async with shodanSvc(self) as (core, svc, fake):
            await core.nodes("slib.shodan.host --ip 45.33.32.156")
            shodanhash = HOST_SSH["data"][0]["hash"]

            msgs = await core.stormlist("inet:banner | slib.shodan.hash")
            self.stormHasNoErr(msgs)
            self.stormIsInPrint(f"hash:{shodanhash} (the banner from {self.SERVER})", msgs)
            # The banner passes through.
            assert [m[1][0][0] for m in msgs if m[0] == "node"] == ["inet:banner"]

            msgs = await core.stormlist('slib.shodan.hash --text foo --text "Hello, world!"')
            self.stormHasNoErr(msgs)
            self.stormIsInPrint("hash:-156908512", msgs)
            self.stormIsInPrint("hash:-1070186941", msgs)

            msgs = await core.stormlist("[ inet:fqdn=vertex.link ] | slib.shodan.hash")
            self.stormIsInWarn("The node form inet:fqdn is not supported", msgs)

            # Local only, no Shodan API calls.
            assert not [r for r in fake.requests if r["path"] != "/api/shodan/host/45.33.32.156"]

    async def test_search_banner(self):
        async with shodanSvc(self) as (core, svc, fake):
            await core.nodes("slib.shodan.host --ip 45.33.32.156")
            shodanhash = HOST_SSH["data"][0]["hash"]

            msgs = await core.stormlist(
                f"inet:server={self.SERVER} -> inet:banner | slib.shodan.search"
            )
            self.stormHasNoErr(msgs)
            searches = [r for r in fake.requests if r["path"] == "/api/shodan/host/search"]
            assert [r["query"]["query"] for r in searches] == [f"hash:{shodanhash}"]
            nodes = [m[1][0] for m in msgs if m[0] == "node"]
            assert nodes == [("inet:ipv4", 134744072), ("inet:ipv6", "2001:4860:4860::8888")]

            msgs = await core.stormlist(
                f'inet:server={self.SERVER} -> inet:banner | slib.shodan.search "country:US"'
            )
            self.stormHasNoErr(msgs)
            assert (
                fake.last("/api/shodan/host/search")["query"]["query"]
                == f"hash:{shodanhash} country:US"
            )
            searches = [r for r in fake.requests if r["path"] == "/api/shodan/host/search"]
            assert len(searches) == 2

            msgs = await core.stormlist(
                f"inet:server={self.SERVER} -> inet:banner | slib.shodan.search --count"
            )
            self.stormHasNoErr(msgs)
            self.stormIsInPrint(f"Total results: 1234 (hash:{shodanhash})", msgs)
            assert fake.last("/api/shodan/host/count")["query"]["query"] == f"hash:{shodanhash}"
            assert not [m for m in msgs if m[0] == "node"]
            assert len([r for r in fake.requests if r["path"] == "/api/shodan/host/search"]) == 2

            # Unsupported forms are skipped, and the query isn't run on its own instead.
            msgs = await core.stormlist(
                '[ inet:email=visi@vertex.link ] | slib.shodan.search "nginx"'
            )
            self.stormIsInWarn("The node form inet:email is not supported", msgs)
            assert not [m for m in msgs if m[0] == "node"]
            assert len([r for r in fake.requests if r["path"] == "/api/shodan/host/search"]) == 2


class TestShodanStormSearchInputs(s_tests.SynTest):
    """Every form slib.shodan.search takes as input, and the query it becomes."""

    async def countQuery(self, core, fake, storm, opts=None):
        """Run storm piped to slib.shodan.search --count, return the queries counted."""
        before = len(fake.requests)
        msgs = await core.stormlist(f"{storm} | slib.shodan.search --count", opts=opts)
        self.stormHasNoErr(msgs)
        queries = [
            r["query"]["query"]
            for r in fake.requests[before:]
            if r["path"] == "/api/shodan/host/count"
        ]
        return queries, msgs

    async def test_search_inputs(self):
        async with shodanSvc(self) as (core, svc, fake):
            sha1 = "e652c8bd1cafd04a44239fa8dab0c59deacb79ee"
            cpe = "cpe:2.3:a:openbsd:openssh:6.6.1p1:*:*:*:*:*:*:*"
            for storm, expected in (
                (
                    f"[ crypto:x509:cert=* :sha1={sha1} :serial=0102ab ]",
                    f"ssl.cert.fingerprint:{sha1}",
                ),
                ("[ crypto:x509:cert=* :serial=00003e1d6026 ]", "ssl.cert.serial:0x3e1d6026"),
                (
                    f"[ inet:tls:servercert=(tcp://1.2.3.4:443, {{[ crypto:x509:cert=* :sha1={sha1} ]}}) ]",
                    f"ssl.cert.fingerprint:{sha1}",
                ),
                (f'[ it:sec:cpe="{cpe}" ]', 'cpe:"cpe:2.3:a:openbsd:openssh" version:"6.6.1p1"'),
                ('[ it:sec:cpe="cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*" ]', 'cpe:"cpe:2.3:a:f5:nginx"'),
                (
                    f'[ it:prod:softver=* :cpe="{cpe}" :name=other ]',
                    'cpe:"cpe:2.3:a:openbsd:openssh" version:"6.6.1p1"',
                ),
                (
                    "[ it:prod:softver=* :name=nginx :vers=1.25.3 ]",
                    'product:"nginx" version:"1.25.3"',
                ),
                ("[ it:sec:cve=cve-2021-44228 ]", "vuln:CVE-2021-44228"),
                ("[ risk:vuln=* :cve=cve-2021-44228 ]", "vuln:CVE-2021-44228"),
                (f"[ inet:ssl:jarmhash={'b' * 62} ]", f"ssl.jarm:{'b' * 62}"),
                (
                    f"[ inet:tls:ja3s:sample=(tcp://1.2.3.4:443, {'c' * 32}) ]",
                    f"ssl.ja3s:{'c' * 32}",
                ),
                ("[ inet:asn=15169 ]", "asn:AS15169"),
                ("[ inet:cidr4=1.2.3.0/24 ]", "net:1.2.3.0/24"),
                ("[ inet:cidr6=2001:db8::/32 ]", "net:2001:db8::/32"),
                ("[ inet:fqdn=vertex.link ]", 'hostname:"vertex.link"'),
                ("[ inet:server=tcp://1.2.3.4:443 ]", 'ip:"1.2.3.4" port:443'),
                ('[ inet:server="tcp://[2001:db8::1]:22" ]', 'ip:"2001:db8::1" port:22'),
                # A comma is Shodan's OR within a filter's value, so it's escaped (quotes too).
                ('[ ou:org=* :name="github, inc." ]', 'org:"github\\, inc."'),
                ("[ ou:name='say \"hi\"' ]", 'org:"say \\"hi\\""'),
                ('[ it:dev:str="product:nginx port:8080" ]', "product:nginx port:8080"),
                (
                    '[ meta:rule=* :type=svc.shodan.query.local. :text="http.title:test" ]',
                    "http.title:test",
                ),
            ):
                queries, msgs = await self.countQuery(core, fake, storm)
                assert queries == [expected], (storm, queries)

            # The query is AND'd with each node's query.
            before = len(fake.requests)
            await core.nodes('inet:asn=15169 | slib.shodan.search "country:US" --count')
            assert fake.last("/api/shodan/host/count")["query"]["query"] == "asn:AS15169 country:US"
            assert len(fake.requests) == before + 1

    async def test_search_inputs_missing(self):
        async with shodanSvc(self) as (core, svc, fake):
            for storm, warning in (
                ("[ crypto:x509:cert=* ]", "has no :sha1 or :serial"),
                ("[ risk:vuln=* ]", "missing the props needed"),
                ("[ it:prod:softver=* ]", "missing the props needed"),
                ("[ ou:org=* ]", "missing the props needed"),
                ("[ meta:rule=* :type=svc.shodan.query.local. ]", "missing the props needed"),
                (
                    '[ meta:rule=* :type=yara :text="rule x {}" ]',
                    "its :type must be svc.shodan.query.local.",
                ),
                # The bare parent type isn't a saved query.
                (
                    '[ meta:rule=* :type=svc.shodan.query :text="port:1" ]',
                    "its :type must be svc.shodan.query.local.",
                ),
                ("[ inet:email=visi@vertex.link ]", "The node form inet:email is not supported"),
            ):
                queries, msgs = await self.countQuery(core, fake, storm)
                assert queries == [], storm
                self.stormIsInWarn(warning, msgs)

    async def test_search_file_bytes(self):
        async with shodanSvc(self) as (core, svc, fake):
            favicon = base64.b64decode(FAVICON_B64)
            html = SCANME_HTML.encode()
            for byts in (favicon, html):
                async with await core.axon.upload() as fd:
                    await fd.write(byts)
                    await fd.save()

            fav = f"file:bytes=sha256:{hashlib.sha256(favicon).hexdigest()}"
            page = f"file:bytes=sha256:{hashlib.sha256(html).hexdigest()}"

            # Searched by the :mime, image/* is a favicon and text/html is HTML.
            queries, _ = await self.countQuery(core, fake, f"[ {fav} :mime=image/png ]")
            assert queries == [f"http.favicon.hash:{FAVICON_HASH}"]
            queries, _ = await self.countQuery(core, fake, f"[ {page} :mime=text/html ]")
            assert queries == [f"http.html_hash:{SCANME_HTML_HASH}"]

            # --file-hash overrides the :mime.
            await core.nodes(f"{page} [ :mime=text/plain ]")
            queries, msgs = await self.countQuery(core, fake, page)
            assert queries == []
            self.stormIsInWarn("use --file-hash", msgs)
            msgs = await core.stormlist(f"{page} | slib.shodan.search --file-hash html --count")
            self.stormHasNoErr(msgs)
            assert (
                fake.last("/api/shodan/host/count")["query"]["query"]
                == f"http.html_hash:{SCANME_HTML_HASH}"
            )

            # Files over 1 MiB are read from the Axon in chunks.
            big = b"<html>" + b"a" * (2 * 1048576 + 123) + b"</html>"
            async with await core.axon.upload() as fd:
                await fd.write(big)
                await fd.save()
            bigfile = f"file:bytes=sha256:{hashlib.sha256(big).hexdigest()}"
            queries, _ = await self.countQuery(core, fake, f"[ {bigfile} :mime=text/html ]")
            assert queries == [f"http.html_hash:{norm.htmlHash(big)}"]

            # Files that aren't in the Axon.
            queries, msgs = await self.countQuery(
                core, fake, f"[ file:bytes=sha256:{'0' * 64} :mime=image/png ]"
            )
            assert queries == []
            self.stormIsInWarn("isn't in the Axon", msgs)

            # Users need axon.has and axon.get to read the bytes.
            user = await core.auth.addUser("user")
            await user.addRule((True, ("node",)))
            await user.addRule((True, ("slib", "shodan", "user")))
            queries, msgs = await self.countQuery(core, fake, fav, opts={"user": user.iden})
            assert queries == []
            self.stormIsInWarn("Unable to read file:bytes", msgs)

            await user.addRule((True, ("axon", "has")))
            await user.addRule((True, ("axon", "get")))
            queries, _ = await self.countQuery(core, fake, fav, opts={"user": user.iden})
            assert queries == [f"http.favicon.hash:{FAVICON_HASH}"]

            # slib.shodan.hash prints the same filters.
            msgs = await core.stormlist(f"{fav} {page} | slib.shodan.hash --file-hash html")
            self.stormIsInPrint(f"http.html_hash:{SCANME_HTML_HASH} (file:bytes sha256:", msgs)
            msgs = await core.stormlist(f"{fav} | slib.shodan.hash")
            self.stormIsInPrint(f"http.favicon.hash:{FAVICON_HASH} (file:bytes sha256:", msgs)

    async def test_search_meta_rules(self):
        async with shodanSvc(self) as (core, svc, fake):
            await core.nodes('[ meta:rule=* :type=svc.shodan.query.local. :text="product:nginx" ]')
            await core.nodes('[ meta:rule=* :type=svc.shodan.query.local. :text="port:8080" ]')
            before = len(fake.requests)
            msgs = await core.stormlist(
                "meta:rule:type=svc.shodan.query.local. | slib.shodan.search"
            )
            self.stormHasNoErr(msgs)
            searches = [
                r["query"]["query"]
                for r in fake.requests[before:]
                if r["path"] == "/api/shodan/host/search"
            ]
            assert sorted(searches) == ["port:8080", "product:nginx"]
            # Each search yields the same IPs, uniq'd.
            nodes = [m[1][0] for m in msgs if m[0] == "node"]
            assert nodes == [("inet:ipv4", 134744072), ("inet:ipv6", "2001:4860:4860::8888")]


class TestShodanStormSearch(s_tests.SynTest):
    async def test_search(self):
        async with shodanSvc(self) as (core, svc, fake):
            msgs = await core.stormlist('slib.shodan.search "product:nginx" --facets country')
            self.stormHasNoErr(msgs)
            self.stormIsInPrint("Total results: 1234", msgs)
            nodes = [m[1][0] for m in msgs if m[0] == "node"]
            assert nodes == [("inet:ipv4", 134744072), ("inet:ipv6", "2001:4860:4860::8888")]
            assert fake.last("/api/shodan/host/search")["query"]["minify"] == "false"
            assert len(await core.nodes('inet:server="tcp://[2001:4860:4860::8888]:443"')) == 1

    async def test_search_print_modes(self):
        async with shodanSvc(self) as (core, svc, fake):
            msgs = await core.stormlist('slib.shodan.search "nginx" --count --facets port')
            self.stormIsInPrint("Total results: 1234", msgs)
            self.stormIsInPrint("443", msgs)
            assert not [m for m in msgs if m[0] == "node"]
            assert not [r for r in fake.requests if r["path"] == "/api/shodan/host/search"]

            msgs = await core.stormlist('slib.shodan.search "nginx" --tokens')
            self.stormIsInPrint('"string": "nginx"', msgs)

            msgs = await core.stormlist("slib.shodan.search --filters")
            self.stormIsInPrint("Filters: port, product", msgs)
            self.stormIsInPrint("Facets: country, port", msgs)

            msgs = await core.stormlist("slib.shodan.search")
            self.stormIsInErr("requires a query", msgs)

    async def test_search_error(self):
        async with shodanSvc(self) as (core, svc, fake):
            fake.routes[("GET", "/api/shodan/host/search")] = (403, {"error": "Access denied"})
            msgs = await core.stormlist('slib.shodan.search "nginx"')
            self.stormIsInWarn("Search failed: Access denied", msgs)

    async def test_stream(self):
        async with shodanSvc(self) as (core, svc, fake):
            msgs = await core.stormlist(
                "slib.shodan.stream ports --value 443 --value 53 --limit 0 --timeout 5"
            )
            self.stormHasNoErr(msgs)
            assert fake.last()["path"] == "/stream/shodan/ports/443,53"
            assert [m[1][0] for m in msgs if m[0] == "node"] == [("inet:ipv4", 134744072)]
            assert len(await core.nodes("inet:server")) == 2

            msgs = await core.stormlist("slib.shodan.stream ports")
            self.stormIsInWarn("requires at least one value", msgs)

    async def test_api_errors_in_storm(self):
        # SHODAN-12: Shodan's error shapes reach Storm as warnings: HTML 401 pages, a 429 that
        # is retried, and Streaming API errors.
        async with shodanSvc(self) as (core, svc, fake):
            html = aiohttp.web.Response(
                text="<html><title>401 Unauthorized</title></html>", status=401
            )
            fake.routes[("GET", "/api/api-info")] = html
            msgs = await core.stormlist("slib.shodan.info")
            self.stormIsInWarn("Shodan rejected the API key", msgs)

            calls = []

            def flaky(request):
                calls.append(1)
                if len(calls) == 1:
                    return (429, {"error": "Rate limit reached"})
                return (200, [22, 80])

            fake.routes[("GET", "/api/shodan/ports")] = flaky
            msgs = await core.stormlist("slib.shodan.ref ports")
            self.stormHasNoWarnErr(msgs)
            assert len(calls) == 2

            async def denied(request):
                return aiohttp.web.Response(text="", status=401)

            fake.streamhandler = denied
            msgs = await core.stormlist("slib.shodan.stream --timeout 5")
            self.stormIsInWarn("Shodan rejected the API key", msgs)
            assert not await core.nodes("it:exec:query")


FOUND_FORMS = {"inet:server", "inet:banner", "inet:ipv4", "inet:ipv6"}


class TestShodanStormQueries(s_tests.SynTest):
    """Each Shodan query run is recorded as an it:exec:query."""

    async def test_search_query_node(self):
        async with shodanSvc(self) as (core, svc, fake):
            msgs = await core.stormlist('slib.shodan.search "product:nginx"')
            self.stormHasNoErr(msgs)

            nodes = await core.nodes("it:exec:query")
            assert len(nodes) == 1
            qnode = nodes[0]
            assert qnode.get("text") == "product:nginx"
            assert qnode.get("language") == "shodan"
            assert qnode.get("api:url") == "https://api.shodan.io/shodan/host/search"
            assert qnode.get("synuser") == core.auth.rootuser.iden
            assert qnode.get("time") is not None
            assert qnode.get("offset") == 2
            assert qnode.get("opts") == {
                "command": "slib.shodan.search",
                "limit": 100,
                "page": 1,
                "minify": False,
            }

            # -(found)> only reaches the servers, banners, and IPs of the 2 banners.
            found = await nodeset(core, "it:exec:query -(found)> *")
            assert {form for form, _ in found} == FOUND_FORMS
            assert len([1 for form, _ in found if form == "inet:server"]) == 2
            assert len([1 for form, _ in found if form == "inet:banner"]) == 2
            assert ("inet:ipv4", "8.8.8.8") in found
            assert ("inet:ipv6", "2001:4860:4860::8888") in found

            assert len(await core.nodes(f"it:exec:query <(seen)- meta:source={SVC_GUID}")) == 1

            # The API key is never recorded.
            assert "testkey" not in repr(qnode.pack())

            # Every run is its own execution.
            await core.nodes('slib.shodan.search "product:nginx"')
            assert len(await core.nodes("it:exec:query:text=product:nginx")) == 2

    async def test_search_query_refs(self):
        async with shodanSvc(self) as (core, svc, fake):
            await core.nodes("[ inet:asn=15169 inet:fqdn=vertex.link ]")
            msgs = await core.stormlist(
                "inet:asn=15169 inet:fqdn=vertex.link | slib.shodan.search --yield-query"
            )
            self.stormHasNoErr(msgs)

            # One query per inbound node, each yielded, and each refs its inbound node.
            nodes = [m[1] for m in msgs if m[0] == "node"]
            assert {n[0][0] for n in nodes} == {"it:exec:query"}
            assert {n[1]["props"]["text"] for n in nodes} == {
                "asn:AS15169",
                'hostname:"vertex.link"',
            }

            assert await nodeset(core, "it:exec:query:text=asn:AS15169 -(refs)> *") == {
                ("inet:asn", "15169")
            }
            assert await nodeset(
                core, "it:exec:query:text='hostname:\"vertex.link\"' -(refs)> *"
            ) == {("inet:fqdn", "vertex.link")}
            # Both searches found the same 2 servers.
            assert len(await core.nodes("it:exec:query -(found)> inet:server | uniq")) == 2

    async def test_search_query_not_recorded(self):
        async with shodanSvc(self) as (core, svc, fake):
            # Print-only modes record nothing.
            await core.nodes('slib.shodan.search "nginx" --count --facets port')
            await core.nodes('slib.shodan.search "nginx" --tokens')
            await core.nodes("slib.shodan.search --filters")
            assert not await core.nodes("it:exec:query")

            # Neither does a failed search.
            fake.routes[("GET", "/api/shodan/host/search")] = (403, {"error": "Access denied"})
            msgs = await core.stormlist('slib.shodan.search "nginx"')
            self.stormIsInWarn("Search failed: Access denied", msgs)
            assert not await core.nodes("it:exec:query")

            # A search that matches nothing is still a run.
            fake.routes[("GET", "/api/shodan/host/search")] = (200, {"total": 0, "matches": []})
            msgs = await core.stormlist('slib.shodan.search "nginx" --yield-query')
            self.stormHasNoErr(msgs)
            nodes = [m[1] for m in msgs if m[0] == "node"]
            assert len(nodes) == 1
            assert nodes[0][1]["props"]["offset"] == 0
            assert not await core.nodes("it:exec:query -(found)> *")

    async def test_lib_search(self):
        async with shodanSvc(self) as (core, svc, fake):
            q = """
                $shodan = $lib.import(slib.shodan.lib)
                $res = $shodan.search("product:nginx")
                $lib.print("ips={n} query={t}", n=$res.ips.size(), t=$res.query.props.text)
            """
            msgs = await core.stormlist(q)
            self.stormHasNoErr(msgs)
            self.stormIsInPrint("ips=2 query=product:nginx", msgs)

    async def test_stream_query_node(self):
        async with shodanSvc(self) as (core, svc, fake):
            msgs = await core.stormlist(
                "slib.shodan.stream ports --value 443 --value 53 --limit 0 --timeout 5 --yield-query"
            )
            self.stormHasNoErr(msgs)
            nodes = [m[1] for m in msgs if m[0] == "node"]
            assert [n[0][0] for n in nodes] == ["it:exec:query"]

            qnode = (await core.nodes("it:exec:query"))[0]
            assert qnode.get("text") == "ports:443,53"
            assert qnode.get("api:url") == "https://stream.shodan.io/shodan/ports/443,53"
            assert qnode.get("offset") == 2
            assert qnode.get("opts") == {
                "command": "slib.shodan.stream",
                "kind": "ports",
                "values": ("443", "53"),
                "alert": None,
                "limit": 0,
                "timeout": 5,
            }
            found = await nodeset(core, "it:exec:query -(found)> *")
            assert {form for form, _ in found} == {"inet:server", "inet:banner", "inet:ipv4"}
            assert ("inet:ipv4", "8.8.8.8") in found

            # A stream that can't start records nothing.
            msgs = await core.stormlist("slib.shodan.stream ports")
            self.stormIsInWarn("requires at least one value", msgs)
            assert len(await core.nodes("it:exec:query")) == 1

    async def test_stream_custom_url(self):
        async with shodanSvc(self) as (core, svc, fake):
            await core.nodes('slib.shodan.stream custom --query "port:22 country:US" --timeout 5')
            qnode = (await core.nodes("it:exec:query"))[0]
            assert qnode.get("text") == "port:22 country:US"
            assert (
                qnode.get("api:url")
                == "https://stream.shodan.io/shodan/custom?query=port%3A22+country%3AUS"
            )


class TestShodanStormCount(s_tests.SynTest):
    """slib.shodan.count models the IPs matching a query, from the free count API."""

    async def test_count(self):
        async with shodanSvc(self) as (core, svc, fake):
            msgs = await core.stormlist('slib.shodan.count "product:nginx" --facets country')
            self.stormHasNoErr(msgs)
            # The junk ip facet value is skipped.
            self.stormIsInWarn("Skipping notanip from the count of product:nginx", msgs)
            self.stormIsInPrint("slib.shodan.count: 3 IPs (product:nginx)", msgs)
            # Extra facets are printed, never modeled.
            self.stormIsInPrint("US", msgs)

            nodes = [m[1][0] for m in msgs if m[0] == "node"]
            assert nodes == [
                ("inet:ipv4", 134744072),
                ("inet:ipv6", "2001:4860:4860::8888"),
                ("inet:ipv4", 16909060),
            ]

            # No search credits are used, only the count API.
            assert not [r for r in fake.requests if r["path"] == "/api/shodan/host/search"]

            qnode = (await core.nodes("it:exec:query"))[0]
            assert qnode.get("text") == "product:nginx"
            assert qnode.get("language") == "shodan"
            assert qnode.get("api:url") == "https://api.shodan.io/shodan/host/count"
            assert qnode.get("offset") == 3
            assert qnode.get("opts") == {
                "command": "slib.shodan.count",
                "size": 1000,
                "facets": "country",
                "full": False,
            }

            # Only the IPs are found, and nothing else is modeled from the count.
            assert await nodeset(core, "it:exec:query -(found)> *") == {
                ("inet:ipv4", "8.8.8.8"),
                ("inet:ipv6", "2001:4860:4860::8888"),
                ("inet:ipv4", "1.2.3.4"),
            }
            assert not await core.nodes("inet:server")
            assert not await core.nodes("pol:country")
            assert len(await core.nodes(f"inet:ipv4=1.2.3.4 <(seen)- meta:source={SVC_GUID}")) == 1

    async def test_count_full(self):
        async with shodanSvc(self) as (core, svc, fake):
            fake.facetlimit = 2
            msgs = await core.stormlist('slib.shodan.count "product:nginx" --size 10 --yield-query')
            self.stormHasNoErr(msgs)
            self.stormIsInWarn("Your plan returns at most 2 IPs per count, asked for 10", msgs)
            self.stormIsInWarn(
                "product:nginx returned 2 IPs, the most your plan allows in one call", msgs
            )

            nodes = [m[1] for m in msgs if m[0] == "node"]
            assert [n[0][0] for n in nodes] == ["it:exec:query"]
            assert nodes[0][1]["props"]["opts"]["full"] is True
            assert len(await core.nodes("it:exec:query -(found)> *")) == 2

        # A --size under the plan's limit that the IPs fill isn't blamed on the plan.
        async with shodanSvc(self) as (core, svc, fake):
            await core.nodes('slib.shodan.count "product:nginx"')
            msgs = await core.stormlist('slib.shodan.count "product:nginx" --size 2')
            self.stormIsInWarn("returned 2 IPs, the size asked for", msgs)
            self.stormNotInWarn("the most your plan allows", msgs)

    async def test_count_inputs(self):
        async with shodanSvc(self) as (core, svc, fake):
            await core.nodes("[ inet:asn=15169 inet:fqdn=vertex.link ]")
            msgs = await core.stormlist(
                'inet:asn=15169 inet:fqdn=vertex.link | slib.shodan.count "country:US" --yield-query'
            )
            self.stormHasNoErr(msgs)

            queries = sorted(
                r["query"]["query"] for r in fake.requests if r["path"] == "/api/shodan/host/count"
            )
            # The first count also learns the plan's limit, so it's sent twice.
            assert queries == [
                "asn:AS15169 country:US",
                "asn:AS15169 country:US",
                'hostname:"vertex.link" country:US',
            ]

            assert len(await core.nodes("it:exec:query")) == 2
            assert await nodeset(
                core, "it:exec:query:text='asn:AS15169 country:US' -(refs)> *"
            ) == {("inet:asn", "15169")}

    async def test_count_errors(self):
        async with shodanSvc(self) as (core, svc, fake):
            msgs = await core.stormlist("slib.shodan.count")
            self.stormIsInErr("requires a query or inbound nodes", msgs)

            fake.routes[("GET", "/api/shodan/host/count")] = (403, {"error": "Access denied"})
            msgs = await core.stormlist('slib.shodan.count "nginx"')
            self.stormIsInWarn("Counting nginx failed: Access denied", msgs)
            assert not await core.nodes("it:exec:query")

            q = """
                $shodan = $lib.import(slib.shodan.lib)
                if ($shodan.count("nginx") = $lib.null) { $lib.print("null") }
            """
            msgs = await core.stormlist(q)
            self.stormIsInPrint("null", msgs)

        async with shodanSvc(self, apikey=None) as (core, svc, fake):
            msgs = await core.stormlist('slib.shodan.count "nginx"')
            self.stormIsInWarn("No Shodan API key is configured", msgs)


class TestShodanStormHistory(s_tests.SynTest):
    """slib.shodan.host --history builds the IP's meta:timeline, one meta:event per banner."""

    async def events(self, core):
        """Return {:title: [(:summary, {(form, repr) refs}), ...]} for the IP's timeline events."""

        events = {}
        for node in await core.nodes(
            f'meta:timeline:title="Shodan history: {HISTORY_IP}" -> meta:event'
        ):
            refs = await nodeset(core, f"meta:event={node.ndef[1]} -(refs)> *")
            events.setdefault(node.get("title"), []).append((node.get("summary"), refs))
        return events

    async def test_history_timeline(self):
        async with shodanSvc(self) as (core, svc, fake):
            msgs = await core.stormlist(f"slib.shodan.host --ip {HISTORY_IP} --history")
            self.stormHasNoErr(msgs)

            # A plain lookup for the current data, then the history (which lags it).
            lookups = [
                r["query"].get("history")
                for r in fake.requests
                if r["path"] == f"/api/shodan/host/{HISTORY_IP}"
            ]
            assert lookups == ["false", "true"]

            # Only the current vulns are modeled, not ones only in the history.
            assert {n.get("cve") for n in await core.nodes("risk:vulnerable -> risk:vuln")} == {
                "cve-2023-48795"
            }
            assert await nodeset(core, "risk:vulnerable :node -> *") == {
                ("inet:ipv4", HISTORY_IP),
                ("inet:server", f"tcp://{HISTORY_IP}:22"),
            }
            assert not await core.nodes("it:sec:cve=cve-2011-3192")

            # Nor the history's old ASN.
            assert (await core.nodes(f"inet:ipv4={HISTORY_IP}"))[0].get("asn") == 64496
            assert not await core.nodes("inet:asn=1111")

            # A historical banner's Shodan tags go on its inet:banner, not the current server.
            # Synapse tags use "_" for "-".
            assert await nodeset(core, "#rep.shodan.self_signed") == {
                ("inet:banner", (f"tcp://{HISTORY_IP}:22", "SSH-2.0-OpenSSH_8.9p1"))
            }
            # One without an inet:banner (its data was truncated) has nowhere to put them.
            assert not await core.nodes("#rep.shodan.honeypot")

            tls = await core.nodes("meta:timeline")
            assert len(tls) == 1
            assert tls[0].get("title") == f"Shodan history: {HISTORY_IP}"
            assert tls[0].get("type") == "svc.shodan.host.history."
            # The guid is the same as $lib.guid(slib.shodan, history, <ip>) made before 0.17.0.
            guid = await core.callStorm(
                "return($lib.guid(slib.shodan, history, $ip))", opts={"vars": {"ip": HISTORY_IP}}
            )
            assert tls[0].ndef[1] == guid
            assert "90 days" in tls[0].get("summary")
            assert await nodeset(core, "meta:timeline -(refs)> *") == {("inet:ipv4", HISTORY_IP)}
            assert len(await core.nodes(f"meta:timeline <(seen)- meta:source={SVC_GUID}")) == 1

            evnodes = await core.nodes("meta:event")
            assert len(evnodes) == 4
            assert {n.get("type") for n in evnodes} == {"svc.shodan.banner."}
            assert {n.get("timeline") for n in evnodes} == {tls[0].ndef[1]}
            times = sorted(n.repr("time") for n in evnodes)
            assert times == [
                "2026/08/01 00:00:00.000",
                "2026/08/15 06:30:00.123",
                "2026/09/01 12:00:00.000",
                "2026/10/01 12:00:00.000",
            ]

            ip = ("inet:ipv4", HISTORY_IP)
            ssh = {("inet:server", f"tcp://{HISTORY_IP}:22"), ip}
            sshbanner = await nodeset(core, f"inet:server=tcp://{HISTORY_IP}:22 -> inet:banner")
            assert len(sshbanner) == 1

            events = await self.events(core)
            # Both crawls of the same SSH banner reference the same inet:banner.
            assert sorted(events["tcp/22 OpenSSH 8.9p1"], key=str) == [
                ("Crawler crawler-a", ssh | sshbanner),
                ("Crawler crawler-b", ssh | sshbanner),
            ]
            # No _shodan.id, so it's keyed by the crawl's fields.
            [(summary, refs)] = events["tcp/80 http"]
            assert summary == "Crawler crawler-a"
            assert {form for form, _ in refs} == {"inet:server", "inet:banner", "inet:ipv4"}
            # Shodan truncated the data, so there's no inet:banner to reference.
            assert events["tcp/443 https"] == [
                (
                    "On-demand scan SCAN1 (truncated: data, http.html)",
                    {("inet:server", f"tcp://{HISTORY_IP}:443"), ip},
                )
            ]
            assert not await core.nodes(f"inet:server=tcp://{HISTORY_IP}:443 -> inet:banner")

            # Re-running adds nothing, and keeps analyst edits.
            await core.nodes(
                'meta:event:title="tcp/80 http" [ :title="web server" :summary="checked" ]'
            )
            before = await nodeset(core, ".created")
            edges = len(await core.nodes("meta:event -(refs)> *"))
            await core.nodes(f"slib.shodan.host --ip {HISTORY_IP} --history")
            assert await nodeset(core, ".created") == before
            assert len(await core.nodes("meta:event -(refs)> *")) == edges
            assert len(await core.nodes('meta:event:title="web server" +:summary=checked')) == 1

    async def test_history_timeline_options(self):
        async with shodanSvc(self) as (core, svc, fake):
            # Plain lookups don't build a timeline.
            await core.nodes(f"slib.shodan.host --ip {HISTORY_IP}")
            assert not await core.nodes("meta:timeline")

            # Unless asked, and --no-timeline opts a history lookup out.
            await core.nodes(f"slib.shodan.host --ip {HISTORY_IP} --history --no-timeline")
            assert not await core.nodes("meta:timeline")

            # The latest banners are added with --timeline, and history fills in the rest.
            await core.nodes(f"[ inet:ipv4={HISTORY_IP} ] | slib.shodan.host --timeline")
            assert len(await core.nodes("meta:event")) == 2
            await core.nodes(f"slib.shodan.host --ip {HISTORY_IP} --history")
            assert len(await core.nodes("meta:timeline")) == 1
            assert len(await core.nodes("meta:event")) == 4

            # Lookups without banners have nothing to add.
            msgs = await core.stormlist("slib.shodan.host --ip 1.1.1.1 --internetdb --timeline")
            self.stormIsInWarn("has no banners to add to a timeline", msgs)
            assert len(await core.nodes("meta:timeline")) == 1

            # From the library, timeline defaults to history.
            q = "$shodan = $lib.import(slib.shodan.lib) $shodan.host(8.8.8.8, history=(true))"
            await core.nodes(q)
            assert len(await core.nodes("meta:timeline")) == 2


class TestShodanStormInputs(s_tests.SynTest):
    """The inbound nodes slib.shodan.host, slib.shodan.trends, and slib.shodan.stream take."""

    async def test_host_inputs(self):
        async with shodanSvc(self) as (core, svc, fake):
            await core.nodes(
                "[ inet:server=tcp://8.8.8.8:443 inet:dns:a=(dns.google, 8.8.8.8)"
                ' inet:banner=(tcp://45.33.32.156:22, "SSH-2.0-test")'
                " inet:dns:aaaa=(v6.vertex.link, 2001:db8::1) ]"
            )
            msgs = await core.stormlist(
                "inet:server=tcp://8.8.8.8:443 inet:dns:a=(dns.google, 8.8.8.8)"
                ' inet:banner=(tcp://45.33.32.156:22, "SSH-2.0-test") inet:dns:aaaa=(v6.vertex.link, 2001:db8::1)'
                " | slib.shodan.host --yield"
            )
            lookups = [
                r["path"] for r in fake.requests if r["path"].startswith("/api/shodan/host/")
            ]
            # The server and A record are for the same IP, so it's looked up once.
            assert lookups == [
                "/api/shodan/host/8.8.8.8",
                "/api/shodan/host/45.33.32.156",
                "/api/shodan/host/2001:db8::1",
            ]
            # The fake has no data for the AAAA record's IP.
            self.stormIsInWarn("Host lookup of 2001:db8::1 failed", msgs)
            nodes = [m[1][0] for m in msgs if m[0] == "node"]
            assert nodes == [
                ("inet:ipv4", 134744072),
                ("inet:ipv4", 134744072),
                ("inet:ipv4", 757145756),
            ]

            # Without --yield the inbound nodes pass through.
            msgs = await core.stormlist("inet:server=tcp://8.8.8.8:443 | slib.shodan.host")
            assert [m[1][0][0] for m in msgs if m[0] == "node"] == ["inet:server"]

            msgs = await core.stormlist("[ inet:email=visi@vertex.link ] | slib.shodan.host")
            self.stormIsInWarn("The node form inet:email is not supported", msgs)

    async def test_trends_inputs(self):
        async with shodanSvc(self) as (core, svc, fake):
            await core.nodes(
                '[ inet:asn=15169 it:dev:str="apache" it:dev:str="ssh.hassh:abc port:22"'
                " it:dev:str='http.title:\"Index of: /\" (port:80)' ]"
            )
            msgs = await core.stormlist(
                'inet:asn=15169 it:dev:str | slib.shodan.trends "country:US"'
            )
            self.stormHasNoErr(msgs)

            # Text in a quoted value isn't mistaken for a filter.
            queries = sorted(
                r["query"]["query"] for r in fake.requests if r["path"] == "/trends/api/v1/search"
            )
            assert queries == [
                "apache country:US",
                "asn:AS15169 country:US",
                'http.title:"Index of: /" (port:80) country:US',
            ]
            self.stormIsInWarn("Trends doesn't support the ssh.hassh filter", msgs)
            self.stormIsInPrint("Total results: 10 (asn:AS15169 country:US)", msgs)

            # Inbound nodes are passed through, except the skipped one.
            assert len([m for m in msgs if m[0] == "node"]) == 3

            msgs = await core.stormlist("slib.shodan.trends")
            self.stormIsInErr("requires a query, inbound nodes, or --filters", msgs)

    async def test_stream_inputs(self):
        async with shodanSvc(self) as (core, svc, fake):
            await core.nodes("[ inet:asn=15169 inet:asn=13335 it:sec:cve=cve-2021-44228 ]")
            msgs = await core.stormlist(
                "inet:asn=15169 inet:asn=13335 it:sec:cve | slib.shodan.stream --value 3303 --limit 0 --timeout 5"
            )
            self.stormHasNoErr(msgs)
            self.stormIsInWarn(
                "Skipping it:sec:cve cve-2021-44228, it's for a vulns stream, not asn", msgs
            )
            streams = [r["path"] for r in fake.requests if r["path"].startswith("/stream/")]
            assert streams == ["/stream/shodan/asn/15169,13335,3303"]
            # The IPs are yielded, not the inbound nodes.
            assert [m[1][0] for m in msgs if m[0] == "node"] == [("inet:ipv4", 134744072)]
            assert (await core.nodes("it:exec:query"))[0].get("text") == "asn:15169,13335,3303"

            await core.nodes("[ risk:vuln=* :cve=cve-2021-44228 ]")
            await core.nodes("risk:vuln | slib.shodan.stream --timeout 5")
            assert fake.last()["path"] == "/stream/shodan/vulns/CVE-2021-44228"

            await core.nodes("[ pol:country=* :iso2=us ]")
            await core.nodes("pol:country | slib.shodan.stream --timeout 5")
            assert fake.last()["path"] == "/stream/shodan/countries/US"

            await core.nodes('[ meta:rule=* :type=svc.shodan.query.local. :text="port:22" ]')
            await core.nodes('[ meta:rule=* :type=svc.shodan.query.local. :text="port:80" ]')
            msgs = await core.stormlist("meta:rule | slib.shodan.stream --timeout 5")
            self.stormIsInWarn("A custom stream takes one query", msgs)
            assert fake.last()["path"] == "/stream/shodan/custom"
            assert fake.last()["query"]["query"] in ("port:22", "port:80")

            # A type given decides the stream.
            msgs = await core.stormlist(
                "inet:asn=15169 | slib.shodan.stream ports --value 443 --timeout 5"
            )
            self.stormIsInWarn("it's for a asn stream, not ports", msgs)
            assert fake.last()["path"] == "/stream/shodan/ports/443"

            # Even banners, which skips every inbound node for another type.
            msgs = await core.stormlist("inet:asn=15169 | slib.shodan.stream banners --timeout 5")
            self.stormIsInWarn("it's for a asn stream, not banners", msgs)
            assert fake.last()["path"] == "/stream/shodan/banners"

            msgs = await core.stormlist("[ inet:email=visi@vertex.link ] | slib.shodan.stream")
            self.stormIsInWarn("The node form inet:email is not supported", msgs)

            # Inbound nodes that can't be streamed mean no stream, not the unfiltered banners one.
            before = len([r for r in fake.requests if r["path"].startswith("/stream/")])
            msgs = await core.stormlist("[ risk:vuln=* ] | slib.shodan.stream --timeout 5")
            self.stormIsInWarn("None of the inbound nodes could be streamed", msgs)
            assert len([r for r in fake.requests if r["path"].startswith("/stream/")]) == before
            assert not [m for m in msgs if m[0] == "node"]


class TestShodanStormDedupe(s_tests.SynTest):
    """Inbound nodes that boil down to the same Shodan request only make it once per run."""

    BANNERS = (
        '[ inet:banner=(tcp://1.2.3.4:22, "SSH-2.0-same") inet:banner=(tcp://5.6.7.8:22, "SSH-2.0-same")'
        ' inet:banner=(tcp://5.6.7.8:2222, "SSH-2.0-other") ]'
    )

    def sent(self, fake, path):
        return [r["query"]["query"] for r in fake.requests if r["path"] == path]

    async def test_search_dedupe(self):
        async with shodanSvc(self) as (core, svc, fake):
            await core.nodes(self.BANNERS)
            same = norm.bannerHash("SSH-2.0-same")
            other = norm.bannerHash("SSH-2.0-other")

            # Lifted by IP, the search creates other banners while the lift is still running.
            msgs = await core.stormlist(
                "inet:banner:server:ipv4=1.2.3.4 inet:banner:server:ipv4=5.6.7.8 | slib.shodan.search"
            )
            self.stormHasNoErr(msgs)
            assert sorted(self.sent(fake, "/api/shodan/host/search")) == sorted(
                [f"hash:{same}", f"hash:{other}"]
            )
            self.stormIsInPrint("1 inbound nodes had the same query as an earlier one", msgs)

            # The one run refs both banners with that text.
            assert len(await core.nodes("it:exec:query")) == 2
            refs = await nodeset(core, f"it:exec:query:text=hash:{same} -(refs)> *")
            assert refs == {
                ("inet:banner", node.repr())
                for node in await core.nodes('inet:banner:text="SSH-2.0-same"')
            }

            # A risk:vuln and its CVE are the same search, and print-only modes skip repeats too.
            await core.nodes("[ risk:vuln=* :cve=cve-2021-44228 it:sec:cve=cve-2021-44228 ]")
            before = len(self.sent(fake, "/api/shodan/host/count"))
            await core.nodes("risk:vuln:cve it:sec:cve | slib.shodan.search --count")
            assert self.sent(fake, "/api/shodan/host/count")[before:] == ["vuln:CVE-2021-44228"]

    async def test_inbound_feedback(self):
        """Lifts of a form a command creates don't feed it its own results, unless --stream-inbound."""
        async with shodanSvc(self) as (core, svc, fake):
            await core.nodes(self.BANNERS)
            searches = lambda: self.sent(fake, "/api/shodan/host/search")

            # The searches create more banners, but only the 2 distinct banners lifted are searched.
            msgs = await core.stormlist("inet:banner | slib.shodan.search")
            self.stormHasNoErr(msgs)
            assert len(searches()) == 2
            assert [m[1][0] for m in msgs if m[0] == "node"] == [
                ("inet:ipv4", 134744072),
                ("inet:ipv6", "2001:4860:4860::8888"),
            ]
            assert len(await core.nodes("inet:banner")) == 5

            # Streamed, the lift also returns banners the searches created.
            await core.nodes("inet:banner | slib.shodan.search --stream-inbound")
            assert len(searches()) > 4

    async def test_inbound_feedback_dns(self):
        async with shodanSvc(self) as (core, svc, fake):
            # A domain lookup creates subdomains, which aren't looked up too.
            domains = lambda: [
                r["path"] for r in fake.requests if r["path"].startswith("/api/dns/domain/")
            ]
            await core.nodes("[ inet:fqdn=vertex.link ]")
            msgs = await core.stormlist(
                "inet:fqdn:zone=vertex.link | slib.shodan.dns.domain --yield"
            )
            assert domains() == ["/api/dns/domain/vertex.link"]
            assert {m[1][0][1] for m in msgs if m[0] == "node"} == {
                "www.vertex.link",
                "api.vertex.link",
            }

            # Streamed, the same lift also returns the subdomains it created.
            await core.nodes("inet:fqdn:zone=vertex.link | slib.shodan.dns.domain --stream-inbound")
            assert "/api/dns/domain/www.vertex.link" in domains()
            fake.requests.clear()
            msgs = await core.stormlist("inet:fqdn=vertex.link | slib.shodan.enrich")
            assert domains() == ["/api/dns/domain/vertex.link"]
            assert [m[1][0] for m in msgs if m[0] == "node"] == [("inet:fqdn", "vertex.link")]

            # Resolving creates an IP, which isn't reverse resolved too.
            await core.nodes("inet:fqdn=vertex.link | slib.shodan.dns.lookup")
            await core.nodes("inet:fqdn=vertex.link inet:ipv4=1.2.3.4 | slib.shodan.dns.lookup")
            reverses = [r for r in fake.requests if r["path"] == "/api/dns/reverse"]
            assert len(reverses) == 1

    async def test_count_trends_dedupe(self):
        async with shodanSvc(self) as (core, svc, fake):
            await core.nodes(self.BANNERS)
            same = norm.bannerHash("SSH-2.0-same")

            msgs = await core.stormlist("inet:banner | slib.shodan.count")
            self.stormHasNoErr(msgs)
            self.stormIsInPrint("each query was counted once", msgs)
            # Learning the plan's limit sends the first query twice.
            assert self.sent(fake, "/api/shodan/host/count").count(f"hash:{same}") == 2
            assert len(await core.nodes("it:exec:query")) == 2
            assert (
                len(await core.nodes(f"it:exec:query:text=hash:{same} -(refs)> inet:banner")) == 2
            )

            msgs = await core.stormlist("inet:banner | slib.shodan.trends")
            self.stormIsInPrint("each query was run once", msgs)
            assert self.sent(fake, "/trends/api/v1/search").count(f"hash:{same}") == 1
            assert len(self.sent(fake, "/trends/api/v1/search")) == 2

    async def test_lookup_dedupe(self):
        async with shodanSvc(self) as (core, svc, fake):
            await core.nodes(
                "[ risk:vuln=* :cve=cve-2021-44228 risk:vuln=* :cve=cve-2021-44228 it:sec:cve=cve-2021-44228 ]"
            )
            cvedb = lambda: [r for r in fake.requests if r["path"] == "/cvedb/cve/CVE-2021-44228"]

            msgs = await core.stormlist("risk:vuln:cve it:sec:cve | slib.shodan.cve --yield")
            self.stormHasNoErr(msgs)
            assert len(cvedb()) == 1
            await core.nodes("slib.shodan.cve --cve CVE-2021-44228 --cve cve-2021-44228")
            assert len(cvedb()) == 2

            msgs = await core.stormlist("risk:vuln:cve it:sec:cve | slib.shodan.enrich")
            self.stormHasNoErr(msgs)
            assert len(cvedb()) == 3

            # Scan and alert targets are added once.
            await core.nodes("[ inet:ipv4=8.8.8.8 ] | slib.shodan.scan --ip 8.8.8.8 --ip 8.8.8.8")
            assert fake.last("/api/shodan/scan")["form"]["ips"] == "8.8.8.8"


class TestShodanStormSavedQueries(s_tests.SynTest):
    """Community (Shodan's directory) and local saved queries, as meta:rule nodes."""

    async def test_queries_community(self):
        async with shodanSvc(self) as (core, svc, fake):
            # Listing alone stores nothing.
            msgs = await core.stormlist("slib.shodan.queries --source shodan")
            self.stormHasNoErr(msgs)
            self.stormIsInPrint("Total saved queries: 2", msgs)
            self.stormNotInPrint("Stored saved queries", msgs)
            assert not await core.nodes("meta:rule")

            msgs = await core.stormlist("slib.shodan.queries --source shodan --yield")
            self.stormHasNoErr(msgs)
            rules = {n.get("text"): n for n in await core.nodes("meta:rule")}
            assert len([m for m in msgs if m[0] == "node"]) == 2

            webcam = rules["webcam"]
            assert webcam.get("type") == "svc.shodan.query.community."
            # Synapse lower-cases :name.
            assert webcam.get("name") == "[community] webcams"
            assert webcam.get("desc") == "Open webcams"
            assert webcam.repr("created") == "2021/05/15 21:52:55.316"
            assert webcam.get("url") == "https://www.shodan.io/search?query=webcam"
            assert {"rep.shodan.query.webcam", "rep.shodan.query.iot"} <= set(webcam.tags)
            assert (
                len(await core.nodes(f"meta:rule:text=webcam <(seen)- meta:source={SVC_GUID}")) == 1
            )

            # Without a title, the name is the query.
            other = rules['port:8080 "Server: thing"']
            assert other.get("name") == '[community] port:8080 "server: thing"'
            assert other.get("desc") is None

            # Copying again keeps analyst edits, and the prefix isn't doubled.
            await core.nodes('meta:rule:text=webcam [ :desc="our notes" ]')
            msgs = await core.stormlist("slib.shodan.queries --source shodan --yield")
            assert len(await core.nodes("meta:rule")) == 2
            webcam = (await core.nodes("meta:rule:text=webcam"))[0]
            assert (webcam.get("name"), webcam.get("desc")) == ("[community] webcams", "our notes")
            self.stormIsInPrint("shodan (stored)", msgs)

            # A title that already has the prefix keeps one.
            await core.nodes(
                '$model = $lib.import(slib.shodan.model) $model.communityRule(({"query": "x", "title": "[Community] X"}))'
            )
            assert (await core.nodes("meta:rule:text=x"))[0].get("name") == "[community] x"

    async def test_queries_local(self):
        async with shodanSvc(self) as (core, svc, fake):
            before = len(fake.requests)
            msgs = await core.stormlist(
                'slib.shodan.query.save "webcam" --name "My webcams" --desc "mine" --yield'
            )
            self.stormHasNoErr(msgs)
            self.stormIsInPrint("Saved my webcams (webcam)", msgs)
            # Saving never contacts Shodan.
            assert len(fake.requests) == before

            nodes = [m[1] for m in msgs if m[0] == "node"]
            assert len(nodes) == 1
            local = (await core.nodes("meta:rule:type=svc.shodan.query.local."))[0]
            assert (local.get("text"), local.get("name"), local.get("desc")) == (
                "webcam",
                "my webcams",
                "mine",
            )
            assert local.get("created") is not None
            # Like every node the package makes, it's linked to the meta:source.
            assert len(await core.nodes(f"meta:source={SVC_GUID} -(seen)> meta:rule")) == 1

            # Saving it again keeps the existing one.
            msgs = await core.stormlist('slib.shodan.query.save "webcam" --name "Other"')
            self.stormIsInWarn("webcam is already a local saved query (my webcams)", msgs)
            assert len(await core.nodes("meta:rule")) == 1

            msgs = await core.stormlist('slib.shodan.query.save " " --name "Empty"')
            self.stormIsInErr("can't be empty", msgs)

            # The community copy of the same text is a separate node.
            await core.nodes("slib.shodan.queries --source shodan --yield")
            assert len(await core.nodes("meta:rule:text=webcam")) == 2
            assert len(await core.nodes("meta:rule")) == 3

            # A hand-made local rule (another guid) is found by its :text.
            await core.nodes(
                '[ meta:rule=* :type=svc.shodan.query.local. :name="Old" :text="port:22" ]'
            )
            msgs = await core.stormlist('slib.shodan.query.save "port:22" --name "SSH"')
            self.stormIsInWarn("port:22 is already a local saved query (old)", msgs)
            await core.nodes('[ meta:rule=* :type=other :name="Not shodan" :text="port:23" ]')
            # The bare parent type isn't a saved query.
            await core.nodes('[ meta:rule=* :type=svc.shodan.query :name="Bare" :text="port:24" ]')

            msgs = await core.stormlist("slib.shodan.queries --source local --yield")
            self.stormHasNoErr(msgs)
            self.stormIsInPrint("Stored saved queries: 4", msgs)
            assert {m[1][1]["props"]["name"] for m in msgs if m[0] == "node"} == {
                "my webcams",
                "[community] webcams",
                '[community] port:8080 "server: thing"',
                "old",
            }

            # Searching stored queries matches name/text/desc, ignoring case, and isn't a regex.
            msgs = await core.stormlist('slib.shodan.queries --source local --search "WEBCAMS"')
            self.stormIsInPrint("Stored saved queries: 2", msgs)
            msgs = await core.stormlist('slib.shodan.queries --source local --search "\\"server:"')
            self.stormIsInPrint("Stored saved queries: 1", msgs)
            msgs = await core.stormlist('slib.shodan.queries --source local --search ".*"')
            self.stormIsInPrint("Stored saved queries: 0", msgs)

            # Both sources by default, stored queries first.
            fake.requests.clear()
            msgs = await core.stormlist("slib.shodan.queries")
            self.stormIsInPrint("Stored saved queries: 4", msgs)
            self.stormIsInPrint("Total saved queries: 2", msgs)
            assert [r["path"] for r in fake.requests] == ["/api/shodan/query"]

            msgs = await core.stormlist("slib.shodan.queries --source local --tags")
            self.stormIsInWarn("--tags lists Shodan's directory tags", msgs)
            msgs = await core.stormlist("slib.shodan.queries --source local --page 2")
            self.stormIsInWarn(
                "--page, --pages, --sort, and --order only apply to Shodan's directory", msgs
            )

    async def test_queries_search(self):
        async with shodanSvc(self) as (core, svc, fake):
            await core.nodes('slib.shodan.query.save "port:22" --name "Webcam SSH"')

            # Shodan's directory search, when it works.
            msgs = await core.stormlist("slib.shodan.queries --search webcam")
            self.stormHasNoErr(msgs)
            self.stormIsInPrint("Stored saved queries: 1", msgs)
            self.stormIsInPrint("Total saved queries: 1", msgs)
            self.stormNotInWarn("unavailable", msgs)
            assert fake.last()["path"] == "/api/shodan/query/search"
            assert fake.last()["query"] == {"query": "webcam", "page": "1", "key": "testkey"}

            # Like the live API now, the search is unavailable: directory pages are matched instead.
            unavailable = (503, {"error": "Query search unavailable at the moment"})
            fake.routes[("GET", "/api/shodan/query/search")] = unavailable
            fake.requests.clear()
            msgs = await core.stormlist("slib.shodan.queries --search IOT --pages 3 --yield")
            self.stormHasNoErr(msgs)
            self.stormIsInWarn("Query search unavailable at the moment", msgs)
            self.stormIsInWarn(
                "only the 2 directory queries on the --pages listed (of 2) were searched", msgs
            )
            self.stormIsInPrint("Stored saved queries: 0", msgs)
            self.stormIsInPrint("Total saved queries: 1", msgs)
            # Matched on the tag, and the directory ran out after one page.
            assert [m[1][1]["props"]["text"] for m in msgs if m[0] == "node"] == ["webcam"]
            assert [r["path"] for r in fake.requests] == [
                "/api/shodan/query/search",
                "/api/shodan/query",
            ]

            # Once copied, the stored search finds it too, without Shodan.
            fake.requests.clear()
            msgs = await core.stormlist("slib.shodan.queries --source local --search webcam")
            self.stormIsInPrint("Stored saved queries: 2", msgs)
            assert not fake.requests

            # Other errors aren't hidden by the fallback.
            fake.routes[("GET", "/api/shodan/query/search")] = (400, {"error": "Bad query"})
            msgs = await core.stormlist("slib.shodan.queries --source shodan --search webcam")
            self.stormIsInWarn("Listing saved queries failed", msgs)
            self.stormNotInWarn("unavailable", msgs)

            msgs = await core.stormlist("slib.shodan.queries --source shodan --pages 0")
            self.stormIsInWarn("--pages must be at least 1", msgs)

    async def test_run_saved_queries(self):
        async with shodanSvc(self) as (core, svc, fake):
            await core.nodes('slib.shodan.query.save "product:nginx" --name nginx')
            await core.nodes('[ meta:rule=* :type=svc.shodan.query.local. :text="port:8080" ]')
            await core.nodes("slib.shodan.queries --source shodan --yield")

            msgs = await core.stormlist(
                "meta:rule:type^=svc.shodan.query | slib.shodan.search --count"
            )
            self.stormHasNoErr(msgs)
            counted = sorted(
                r["query"]["query"] for r in fake.requests if r["path"] == "/api/shodan/host/count"
            )
            assert counted == sorted(
                ["product:nginx", "port:8080", "webcam", 'port:8080 "Server: thing"']
            )


class TestShodanStormDns(s_tests.SynTest):
    async def test_dns_domain(self):
        async with shodanSvc(self) as (core, svc, fake):
            msgs = await core.stormlist(
                "slib.shodan.dns.domain --domain vertex.link --yield --type A --history"
            )
            self.stormHasNoErr(msgs)
            assert fake.last()["query"]["type"] == "A"
            assert fake.last()["query"]["history"] == "true"
            assert {m[1][0][1] for m in msgs if m[0] == "node"} == {
                "www.vertex.link",
                "api.vertex.link",
            }

            assert len(await core.nodes("inet:dns:a=(vertex.link, 1.2.3.4)")) == 1
            assert len(await core.nodes("inet:dns:cname=(www.vertex.link, vertex.link)")) == 1
            assert len(await core.nodes("inet:dns:mx=(vertex.link, mx.vertex.link)")) == 1
            assert len(await core.nodes("inet:dns:ns=(vertex.link, ns1.vertex.link)")) == 1
            assert len(await core.nodes("inet:dns:txt=(vertex.link, 'v=spf1 -all')")) == 1
            assert len(await core.nodes("inet:dns:aaaa=(api.vertex.link, '2001:db8::1')")) == 1
            assert "rep.shodan.ipv6" in (await core.nodes("inet:fqdn=vertex.link"))[0].tags

            # Inbound nodes pass through without --yield.
            msgs = await core.stormlist("inet:fqdn=vertex.link | slib.shodan.dns.domain")
            assert [m[1][0] for m in msgs if m[0] == "node"] == [("inet:fqdn", "vertex.link")]

    async def test_dns_domain_all_pages(self):
        # --pages 0 reads every page.
        async with shodanSvc(self) as (core, svc, fake):

            def paged(request):
                page = int(request.query["page"])
                data = [{"subdomain": f"s{page}", "type": "A", "value": f"1.2.3.{page}"}]
                return (
                    200,
                    {
                        "domain": "vertex.link",
                        "subdomains": [f"s{page}"],
                        "more": page < 12,
                        "data": data,
                    },
                )

            fake.routes[("GET", "/api/dns/domain/vertex.link")] = paged
            msgs = await core.stormlist("slib.shodan.dns.domain --domain vertex.link --pages 0")
            self.stormHasNoWarnErr(msgs)
            assert len(await core.nodes("inet:fqdn:domain=vertex.link -> inet:dns:a")) == 12

            msgs = await core.stormlist("slib.shodan.dns.domain --domain vertex.link")
            self.stormIsInWarn("has more DNS results than were retrieved", msgs)

    async def test_dns_domain_unsupported_node(self):
        # An unsupported inbound node only warns: it isn't sent to Shodan and doesn't stop the others.
        async with shodanSvc(self) as (core, svc, fake):
            await core.nodes("[ inet:ipv4=8.8.8.8 inet:fqdn=vertex.link ]")
            msgs = await core.stormlist(
                "inet:ipv4=8.8.8.8 inet:fqdn=vertex.link | slib.shodan.dns.domain --yield"
            )
            self.stormHasNoErr(msgs)
            self.stormIsInWarn("inet:ipv4 is not supported", msgs)
            paths = [r["path"] for r in fake.requests]
            assert not [p for p in paths if "8.8.8.8" in p]
            assert "/api/dns/domain/vertex.link" in paths
            assert {m[1][0][1] for m in msgs if m[0] == "node"} == {
                "www.vertex.link",
                "api.vertex.link",
            }

            # Without --yield, the unsupported node still passes through.
            msgs = await core.stormlist("inet:ipv4=8.8.8.8 | slib.shodan.dns.domain")
            self.stormHasNoErr(msgs)
            assert [m[1][0] for m in msgs if m[0] == "node"] == [("inet:ipv4", 134744072)]

    async def test_dns_lookup(self):
        async with shodanSvc(self) as (core, svc, fake):
            await core.nodes("[ inet:fqdn=vertex.link inet:ipv4=8.8.8.8 ]")

            msgs = await core.stormlist(
                "inet:fqdn=vertex.link inet:ipv4=8.8.8.8 | slib.shodan.dns.lookup --yield"
            )
            self.stormHasNoErr(msgs)
            assert {m[1][0] for m in msgs if m[0] == "node"} == {
                ("inet:ipv4", 16909060),
                ("inet:fqdn", "dns.google"),
            }
            assert len(await core.nodes("inet:dns:a=(vertex.link, 1.2.3.4)")) == 1
            # A reverse lookup is a reverse DNS record, not a forward one.
            assert len(await core.nodes("inet:dns:rev=(8.8.8.8, dns.google)")) == 1
            assert len(await core.nodes("inet:dns:a:fqdn=dns.google")) == 0
            assert (await core.nodes("inet:ipv4=8.8.8.8"))[0].get("dns:rev") == "dns.google"

    async def test_dns_lookup_keeps_dns_rev(self):
        # SHODAN-05: a reverse lookup only sets the IP's :dns:rev when it has none.
        async with shodanSvc(self) as (core, svc, fake):
            await core.nodes("[ inet:ipv4=8.8.8.8 :dns:rev=existing.example.com ]")
            msgs = await core.stormlist("inet:ipv4=8.8.8.8 | slib.shodan.dns.lookup")
            self.stormHasNoErr(msgs)
            assert len(await core.nodes("inet:dns:rev=(8.8.8.8, dns.google)")) == 1
            node = (await core.nodes("inet:ipv4=8.8.8.8"))[0]
            assert node.get("dns:rev") == "existing.example.com"


class TestShodanStormVulns(s_tests.SynTest):
    async def test_cve(self):
        async with shodanSvc(self) as (core, svc, fake):
            msgs = await core.stormlist("slib.shodan.cve --cve cve-2021-44228 --yield --cpes")
            self.stormHasNoErr(msgs)
            nodes = [m for m in msgs if m[0] == "node"]
            assert len(nodes) == 1

            vuln = (await core.nodes("risk:vuln:cve=cve-2021-44228"))[0]
            assert vuln.get("cvss:v3_1:score") == 10.0
            assert vuln.get("cvss:v2_0:score") == 9.3
            assert vuln.get("cve:desc").startswith("Apache Log4j2")
            assert vuln.get("cve:references") == (
                "https://logging.apache.org/log4j/2.x/security.html",
            )
            assert vuln.get("timeline:published") is not None
            assert "rep.shodan.kev" in vuln.tags
            # SHODAN-10: the publish date isn't when Shodan saw it.
            assert vuln.get(".seen") is None
            assert (await core.nodes("it:sec:cve=cve-2021-44228"))[0].get(".seen") is None
            assert len(await core.nodes(f"meta:source={SVC_GUID} -(seen)> risk:vuln")) == 1

            assert len(await core.nodes("it:sec:cve=cve-2021-44228")) == 1

            nodes = await core.nodes("it:prod:softver:cpe")
            assert len(nodes) == 1
            assert nodes[0].get("cves") == ("cve-2021-44228",)
            assert (
                len(await core.nodes(f"meta:source={SVC_GUID} -(seen)> it:prod:softver:cves")) == 1
            )

    async def test_cve_inbound_and_search(self):
        async with shodanSvc(self) as (core, svc, fake):
            await core.nodes(
                "[ it:sec:cve=cve-2021-44228 it:sec:cpe='cpe:2.3:a:apache:log4j:2.0:-:*:*:*:*:*:*' ]"
            )

            msgs = await core.stormlist("it:sec:cve | slib.shodan.cve")
            self.stormHasNoErr(msgs)
            assert len(await core.nodes("risk:vuln:cve=cve-2021-44228")) == 1

            msgs = await core.stormlist("it:sec:cpe | slib.shodan.cve --kev --epss --yield")
            self.stormHasNoErr(msgs)
            query = fake.last("/cvedb/cves")["query"]
            assert query["cpe23"] == "cpe:2.3:a:apache:log4j:2.0:-:*:*:*:*:*:*"
            assert query["is_kev"] == "true"
            assert query["sort_by_epss"] == "true"
            assert [m[1][0][0] for m in msgs if m[0] == "node"] == ["risk:vuln"]

            msgs = await core.stormlist("slib.shodan.cve --product log4j --start 2021-01-01")
            self.stormIsInPrint("Found 1 CVEs", msgs)
            assert fake.last("/cvedb/cves")["query"]["start_date"] == "2021-01-01"

    async def test_cpe(self):
        async with shodanSvc(self) as (core, svc, fake):
            msgs = await core.stormlist("slib.shodan.cpe nginx --yield")
            self.stormHasNoErr(msgs)
            self.stormIsInPrint("cpe:2.3:a:f5:nginx:1.25.3", msgs)
            nodes = [m[1][0] for m in msgs if m[0] == "node"]
            assert nodes == [("it:sec:cpe", "cpe:2.3:a:f5:nginx:1.25.3:*:*:*:*:*:*:*")]

            fake.routes[("GET", "/cvedb/cpes")] = (200, {"total": 42})
            msgs = await core.stormlist("slib.shodan.cpe nginx --count")
            self.stormIsInPrint("Total CPEs: 42", msgs)

    async def test_cve_advisories(self):
        async with shodanSvc(self) as (core, svc, fake):
            msgs = await core.stormlist(
                "slib.shodan.cve --cve ghsa-jfh8-c2jp-5v3q --cve EUVD-2099-0001 --yield"
            )
            self.stormHasNoErr(msgs)
            assert len([m for m in msgs if m[0] == "node"]) == 2

            # The GHSA resolves to its CVE, with the advisory IDs and CWEs added.
            vuln = (await core.nodes("risk:vuln:cve=cve-2021-44228"))[0]
            assert vuln.get("names") == ("euvd-2021-34768", "ghsa-jfh8-c2jp-5v3q")
            assert vuln.get("cwes") == ("CWE-20", "CWE-502")
            assert "https://nvd.nist.gov/vuln/detail/CVE-2021-44228" in vuln.get("cve:references")
            # SHODAN-06: CVEDB's cvss_version of 3.0 means any v3.x, and goes in v3_1 (Log4Shell's
            # score is v3.1), not v3_0.
            assert vuln.get("cvss:v3_1:score") == 10.0
            assert vuln.get("cvss:v3_0:score") is None
            assert vuln.get("cvss:v2_0:score") == 9.3

            # An advisory without a CVE is deconflicted by its ID.
            nodes = await core.nodes("risk:vuln:id=EUVD-2099-0001")
            assert len(nodes) == 1
            assert nodes[0].get("desc") == "A made up advisory without a CVE."
            assert nodes[0].get("cvss:v3_1:score") == 7.5

            await core.nodes("slib.shodan.cve --cve EUVD-2099-0001")
            assert len(await core.nodes("risk:vuln:id=EUVD-2099-0001")) == 1

            # An advisory with an unversioned score leaves the score props unset.
            fake.routes[("GET", "/cvedb/euvd/EUVD-2099-0002")] = (
                200,
                {
                    "euvd_id": "EUVD-2099-0002",
                    "description": "No version.",
                    "cvss": 9.0,
                    "cve": None,
                },
            )
            await core.nodes("slib.shodan.cve --cve EUVD-2099-0002")
            nodes = await core.nodes("risk:vuln:id=EUVD-2099-0002")
            assert len(nodes) == 1
            assert not [p for p in nodes[0].props if p.startswith("cvss:")]

    async def test_cve_count(self):
        async with shodanSvc(self) as (core, svc, fake):
            fake.routes[("GET", "/cvedb/cves")] = (200, {"total": 20})
            msgs = await core.stormlist("slib.shodan.cve --product log4j --kev --count")
            self.stormHasNoErr(msgs)
            self.stormIsInPrint("20 matching CVEs", msgs)
            assert fake.last()["query"]["count"] == "true"
            assert not await core.nodes("risk:vuln")

    async def test_enrich(self):
        async with shodanSvc(self) as (core, svc, fake):
            await core.nodes("""[
                inet:ipv4=8.8.8.8 inet:fqdn=vertex.link it:sec:cve=cve-2021-44228
                (risk:vuln=* :cve=cve-2021-44228) inet:email=visi@vertex.link
            ]""")
            msgs = await core.stormlist("""
                inet:ipv4=8.8.8.8 inet:fqdn=vertex.link it:sec:cve risk:vuln inet:email | slib.shodan.enrich --yield
            """)
            self.stormHasNoErr(msgs)
            self.stormIsInWarn("inet:email is not supported", msgs)
            assert not [r for r in fake.requests if "visi@vertex.link" in r["path"]]
            forms = {m[1][0][0] for m in msgs if m[0] == "node"}
            assert forms == {"inet:ipv4", "inet:fqdn", "risk:vuln"}
            assert len(await core.nodes("inet:ipv4=8.8.8.8 -> inet:server")) == 2
            assert len(await core.nodes("inet:dns:a=(vertex.link, 1.2.3.4)")) == 1


class TestShodanStormPrinting(s_tests.SynTest):
    """Commands that only print Shodan data."""

    async def test_print_cmds(self):
        async with shodanSvc(self) as (core, svc, fake):
            cases = (
                (
                    "slib.shodan.info",
                    ("Name: visi", "API plan: dev", "slib.shodan service IP: 5.6.7.8"),
                ),
                (
                    "slib.shodan.trends product:openssh --facets version",
                    ("Total results: 10", "2026-09", "9.6"),
                ),
                ("slib.shodan.trends --filters", ("Filters: product", "Facets: version")),
                ("slib.shodan.queries", ("Total saved queries: 2", "Webcams")),
                ("slib.shodan.queries --search webcam", ("Webcams",)),
                ("slib.shodan.queries --tags", ("webcam",)),
                ("slib.shodan.ref ports", ("22, 80, 443",)),
                ("slib.shodan.ref protocols", ("HTTPS banner grabber",)),
                ("slib.shodan.ref services", ("SSH",)),
                ("slib.shodan.ref filters", ("port, product",)),
                ("slib.shodan.ref facets", ("country, port",)),
                ("slib.shodan.ref triggers", ("new_service",)),
                ("slib.shodan.ref providers", ("webhook_url",)),
                ("slib.shodan.ref httpheaders", ("User-Agent: test",)),
            )
            for query, prints in cases:
                msgs = await core.stormlist(query)
                self.stormHasNoErr(msgs)
                for text in prints:
                    self.stormIsInPrint(text, msgs)

            assert fake.last("/api/shodan/query/search")["query"]["query"] == "webcam"


class TestShodanStormScanAlerts(s_tests.SynTest):
    async def test_scan(self):
        async with shodanSvc(self) as (core, svc, fake):
            await core.nodes("[ inet:ipv4=8.8.8.8 inet:cidr4=1.2.3.0/24 ]")

            msgs = await core.stormlist(
                "inet:ipv4=8.8.8.8 inet:cidr4 | slib.shodan.scan --ip 9.9.9.9 --wait 30"
            )
            self.stormHasNoErr(msgs)
            self.stormIsInPrint("Submitted scan SCAN1 for 1 IPs, 97 scan credits left", msgs)
            self.stormIsInPrint("Scan SCAN1 is done", msgs)
            self.stormIsInWarn("Not ingesting netblock 1.2.3.0/24", msgs)

            scans = [r for r in fake.requests if r["path"] == "/api/shodan/scan"]
            assert len(scans) == 1
            # Shodan ignores query params on POST /shodan/scan, the IPs must be in a form body.
            assert set(scans[0]["form"]["ips"].split(",")) == {"9.9.9.9", "8.8.8.8", "1.2.3.0/24"}
            assert len(await core.nodes("inet:ipv4=8.8.8.8 -> inet:server")) == 2

            msgs = await core.stormlist("slib.shodan.scan.status")
            self.stormIsInPrint("Total scans: 1", msgs)
            msgs = await core.stormlist("slib.shodan.scan.status SCAN1")
            self.stormIsInPrint("Scan SCAN1: DONE (1 IPs", msgs)
            msgs = await core.stormlist("slib.shodan.scan.internet 8443 https")
            self.stormIsInPrint("Submitted scan ISCAN1", msgs)

            msgs = await core.stormlist("slib.shodan.scan")
            self.stormIsInWarn("Nothing to scan", msgs)

    async def test_scan_wait(self):
        # SHODAN-08: --wait doesn't overshoot (it sleeps at most until the deadline, then checks
        # one last time), and a FAILED scan stops waiting right away.
        async with shodanSvc(self) as (core, svc, fake):
            statuses = lambda: [r for r in fake.requests if r["path"] == "/api/shodan/scan/SCAN1"]
            route = ("GET", "/api/shodan/scan/SCAN1")

            fake.routes[route] = (200, {"id": "SCAN1", "status": "PROCESSING"})
            start = time.monotonic()
            msgs = await core.stormlist("slib.shodan.scan --ip 9.9.9.9 --wait 1")
            assert time.monotonic() - start < 5
            self.stormIsInWarn("Scan SCAN1 is still PROCESSING", msgs)
            assert len(statuses()) == 2

            fake.requests.clear()
            fake.routes[route] = (200, {"id": "SCAN1", "status": "FAILED"})
            start = time.monotonic()
            msgs = await core.stormlist("slib.shodan.scan --ip 9.9.9.9 --wait 300")
            assert time.monotonic() - start < 5
            self.stormIsInWarn("Scan SCAN1 failed, nothing to ingest", msgs)
            assert len(statuses()) == 1
            assert not [r for r in fake.requests if r["path"].startswith("/api/shodan/host/")]

    async def test_alerts(self):
        async with shodanSvc(self) as (core, svc, fake):
            await core.nodes("[ inet:cidr4=1.2.3.0/24 inet:ipv4=5.6.7.8 ]")

            msgs = await core.stormlist(
                "inet:cidr4 inet:ipv4=5.6.7.8 | slib.shodan.alert.add corp --expires 60 --trigger new_service --notifier default"
            )
            self.stormHasNoErr(msgs)
            self.stormIsInPrint("Created alert ALERT1 monitoring 2 IPs/netblocks", msgs)
            self.stormIsInPrint("Enabled trigger new_service", msgs)
            self.stormIsInPrint("Added notifier default", msgs)
            body = fake.last("/api/shodan/alert", "POST")["json"]
            assert body["name"] == "corp"
            assert body["expires"] == 60
            assert sorted(body["filters"]["ip"]) == ["1.2.3.0/24", "5.6.7.8"]

            msgs = await core.stormlist("slib.shodan.alert.list")
            self.stormIsInPrint("Alert ALERT1 - corp", msgs)
            self.stormIsInPrint("Triggers: new_service", msgs)
            assert fake.last()["query"]["include_expired"] == "true"
            msgs = await core.stormlist("slib.shodan.alert.list --active")
            assert fake.last()["query"]["include_expired"] == "false"
            msgs = await core.stormlist("slib.shodan.alert.list --id ALERT1")
            self.stormIsInPrint("IPs: 1.2.3.0/24", msgs)

            msgs = await core.stormlist("""
                slib.shodan.alert.edit ALERT1 --ip 9.9.9.0/24 --append
                    --enable malware --disable new_service
                    --ignore open_database/1.2.3.4:9200 --unignore open_database/1.2.3.4:9200
                    --notifier default --rm-notifier default --ignore bad
            """)
            self.stormIsInPrint("Alert ALERT1 now monitors 2 IPs/netblocks", msgs)
            self.stormIsInPrint("Enabled trigger malware", msgs)
            self.stormIsInPrint("Disabled trigger new_service", msgs)
            self.stormIsInPrint("Ignoring open_database/1.2.3.4:9200", msgs)
            self.stormIsInPrint("No longer ignoring open_database/1.2.3.4:9200", msgs)
            self.stormIsInPrint("Removed notifier default", msgs)
            self.stormIsInWarn("bad is not in the format", msgs)
            body = fake.last("/api/shodan/alert/ALERT1", "POST")["json"]
            assert sorted(body["filters"]["ip"]) == ["1.2.3.0/24", "9.9.9.0/24"]

            # SHODAN-07: an ignored service can't add path segments to reach other endpoints.
            fake.requests.clear()
            for valu in (
                "new_service/1.2.3.4:80/../../../../org/member/visi",
                "new_service/../../org/member/visi",
                "new_service/1.2.3.4:80?x=1",
                "new_service/notanip:80",
                "new_service/1.2.3.4:99999",
                "/1.2.3.4:80",
            ):
                msgs = await core.stormlist(
                    f"slib.shodan.alert.edit ALERT1 --ignore '{valu}' --unignore '{valu}'"
                )
                self.stormIsInWarn(f"{valu} is not in the format", msgs)
            assert not fake.requests
            fake.routes[
                ("PUT", "/api/shodan/alert/ALERT1/trigger/open_database/ignore/[2001:db8::1]:443")
            ] = (
                200,
                {"success": True},
            )
            msgs = await core.stormlist(
                "slib.shodan.alert.edit ALERT1 --ignore 'open_database/[2001:db8::1]:443'"
            )
            self.stormHasNoWarnErr(msgs)
            assert (
                fake.last()["path"]
                == "/api/shodan/alert/ALERT1/trigger/open_database/ignore/[2001:db8::1]:443"
            )

            msgs = await core.stormlist("slib.shodan.alert.del ALERT1")
            self.stormIsInPrint("Deleted alert ALERT1", msgs)

            msgs = await core.stormlist("slib.shodan.alert.edit NOPE --enable x")
            self.stormIsInWarn("Enabling trigger x failed", msgs)

    async def test_notifiers(self):
        async with shodanSvc(self) as (core, svc, fake):
            msgs = await core.stormlist("slib.shodan.notifier.list")
            self.stormIsInPrint("Total notifiers: 1", msgs)
            msgs = await core.stormlist("slib.shodan.notifier.list --id NOTIF1")
            self.stormIsInPrint('"provider": "slack"', msgs)

            msgs = await core.stormlist(
                'slib.shodan.notifier.add slack --desc soc --arg "webhook_url=https://x?a=b"'
            )
            self.stormIsInPrint("Created notifier NOTIF1", msgs)
            # Shodan only reads POST /notifier's arguments from a form body.
            form = fake.last("/api/notifier", "POST")["form"]
            assert form["webhook_url"] == "https://x?a=b"
            assert form["description"] == "soc"
            assert form["provider"] == "slack"

            msgs = await core.stormlist("slib.shodan.notifier.add slack --arg nope")
            self.stormIsInWarn("nope is not in the format", msgs)

            msgs = await core.stormlist("slib.shodan.notifier.edit NOTIF1 --arg to=a@b.c")
            self.stormIsInPrint("Updated notifier NOTIF1", msgs)
            msgs = await core.stormlist("slib.shodan.notifier.del NOTIF1")
            self.stormIsInPrint("Deleted notifier NOTIF1", msgs)


class TestShodanStormAdmin(s_tests.SynTest):
    async def test_admin(self):
        async with shodanSvc(self, apikey=None) as (core, svc, fake):
            msgs = await core.stormlist("slib.shodan.admin.apikey")
            self.stormIsInPrint("No service-wide API key is set", msgs)

            msgs = await core.stormlist("slib.shodan.admin.apikey adminkey")
            self.stormIsInPrint("Set the slib.shodan API key", msgs)
            msgs = await core.stormlist("slib.shodan.admin.apikey")
            self.stormIsInPrint("A service-wide API key is set", msgs)

            msgs = await core.stormlist("slib.shodan.admin.org")
            self.stormIsInPrint("Organization: Vertex (ORG1)", msgs)
            assert fake.last()["query"]["key"] == "adminkey"
            msgs = await core.stormlist("slib.shodan.admin.org --add visi --notify --remove visi")
            self.stormIsInPrint("Added visi", msgs)
            self.stormIsInPrint("Removed visi", msgs)
            assert fake.last("/api/org/member/visi", "PUT")["query"]["notify"] == "true"

            msgs = await core.stormlist("slib.shodan.admin.data")
            self.stormIsInPrint("raw-daily", msgs)
            msgs = await core.stormlist("slib.shodan.admin.data raw-daily")
            self.stormIsInPrint("2026-10-01.json.gz", msgs)

            msgs = await core.stormlist(
                'slib.shodan.admin.request /shodan/host/count --params ({"query": "x"})'
            )
            self.stormIsInPrint('"total": 1234', msgs)
            assert fake.last()["query"]["query"] == "x"
            msgs = await core.stormlist(
                "slib.shodan.admin.request /api/v1/search/facets --base trends"
            )
            self.stormIsInPrint("version", msgs)

            # The Streaming API too, ex. to check whether the key's plan includes it.
            async def noaccess(request):
                return aiohttp.web.json_response({"error": "No stream access"}, status=403)

            fake.streamhandler = noaccess
            msgs = await core.stormlist("slib.shodan.admin.request /shodan/banners --base stream")
            self.stormIsInWarn("No stream access", msgs)
            assert fake.last()["path"] == "/stream/shodan/banners"
            fake.streamhandler = None

            msgs = await core.stormlist("slib.shodan.admin.apikey --clear")
            self.stormIsInPrint("Cleared the slib.shodan API key", msgs)
            msgs = await core.stormlist("slib.shodan.admin.org")
            self.stormIsInWarn("No Shodan API key is configured", msgs)

            msgs = await core.stormlist("slib.shodan.admin.tags --enable --disable")
            self.stormIsInErr("not both", msgs)

            # SHODAN-11: an invalid prefix is refused, and the old one is kept.
            for prefix in ("bad prefix", "", "rep..shodan", "#rep.shodan"):
                msgs = await core.stormlist(
                    "slib.shodan.admin.tags --prefix $p", opts={"vars": {"p": prefix}}
                )
                self.stormIsInErr("isn't a valid tag name", msgs)
            # Case is normalized, like tags.
            msgs = await core.stormlist("slib.shodan.admin.tags --prefix My.Shodan")
            self.stormIsInPrint("prefix=my.shodan", msgs)
            msgs = await core.stormlist("slib.shodan.admin.tags --prefix 'bad prefix'")
            self.stormIsInErr("isn't a valid tag name", msgs)
            msgs = await core.stormlist("slib.shodan.admin.tags")
            self.stormIsInPrint("prefix=my.shodan", msgs)


class TestShodanStormDnsCleanup(s_tests.SynTest):
    """slib.shodan.admin.dns.cleanup replaces the inet:dns:a/aaaa that older versions made from
    Shodan's hostnames (SHODAN-05)."""

    async def _oldHost(self, core, fqdn, ip, time="2026-10-01T12:00:00"):
        # What slib.shodan < 0.17.0 did with a host's hostnames.
        model = "$model = $lib.import(slib.shodan.model)"
        await core.nodes(
            f"{model} $model.ipNode($ip, $time) $model.dnsNode($fqdn, $ip, $time)",
            opts={"vars": {"fqdn": fqdn, "ip": ip, "time": time}},
        )

    async def test_dns_cleanup(self):
        async with shodanSvc(self) as (core, svc, fake):
            # Old-style nodes from host lookups (IPv4 and IPv6), and two with another source.
            await self._oldHost(core, "dns.google", "8.8.8.8")
            await self._oldHost(core, "v6.example.com", "2001:db8::1")
            await self._oldHost(core, "shared.example.com", "8.8.8.8")
            await core.nodes(
                "[ inet:dns:a=(shared.example.com, 8.8.8.8) <(seen)+ { [ meta:source=* :name=other ] } ]"
            )
            await self._oldHost(core, "tagged.example.com", "8.8.8.8")
            await core.nodes("[ inet:dns:a=(tagged.example.com, 8.8.8.8) +#my.analysis ]")

            # Real DNS records: from slib.shodan.dns.domain and a forward slib.shodan.dns.lookup.
            self.stormHasNoErr(await core.stormlist("slib.shodan.dns.domain --domain vertex.link"))
            self.stormHasNoErr(
                await core.stormlist("[ inet:fqdn=vertex.link ] | slib.shodan.dns.lookup")
            )
            # A dns.domain A record for an IP that slib.shodan also looked up.
            await core.nodes("slib.shodan.host --ip 1.2.3.4")
            # An InternetDB hostname has no .seen, so it can't be told from a lookup, and is kept.
            await self._oldHost(core, "one.one.one.one", "1.1.1.1", time=None)
            # Not from slib.shodan at all.
            await core.nodes("[ inet:dns:a=(other.example.com, 8.8.8.8) ]")

            def snapshot():
                return core.nodes("inet:dns:a inet:dns:aaaa inet:dns:rev inet:dns:rev6")

            before = {n.ndef for n in await snapshot()}
            dnsdomain = {
                n.ndef
                for n in await core.nodes(
                    "inet:dns:a:fqdn=vertex.link inet:dns:a:fqdn=www.vertex.link inet:dns:aaaa:fqdn=api.vertex.link"
                )
            }
            assert dnsdomain

            # A dry run changes nothing.
            msgs = await core.stormlist("slib.shodan.admin.dns.cleanup")
            self.stormHasNoWarnErr(msgs)
            self.stormIsInPrint("delete inet:dns:a=('dns.google', '8.8.8.8')", msgs)
            self.stormIsInPrint("Dry run: would delete 2, unlink 2, keep", msgs)
            assert {n.ndef for n in await snapshot()} == before

            msgs = await core.stormlist("slib.shodan.admin.dns.cleanup --apply")
            self.stormHasNoWarnErr(msgs)
            self.stormIsInPrint("Deleted 2, unlinked 2, kept", msgs)

            # The hostname nodes are replaced by reverse DNS records, with their .seen and source.
            assert not await core.nodes("inet:dns:a=(dns.google, 8.8.8.8)")
            assert not await core.nodes("inet:dns:aaaa=(v6.example.com, 2001:db8::1)")
            nodes = await core.nodes(
                f"meta:source={SVC_GUID} -(seen)> inet:dns:rev=(8.8.8.8, dns.google)"
            )
            assert len(nodes) == 1 and nodes[0].get(".seen") is not None
            assert (
                len(
                    await core.nodes(
                        f"meta:source={SVC_GUID} -(seen)> inet:dns:rev6=(2001:db8::1, v6.example.com)"
                    )
                )
                == 1
            )

            # Nodes with another source keep it, only slib.shodan's edge is removed.
            for fqdn in ("shared.example.com", "tagged.example.com"):
                assert len(await core.nodes(f"inet:dns:a=({fqdn}, 8.8.8.8)")) == 1
                assert not await core.nodes(
                    f"inet:dns:a=({fqdn}, 8.8.8.8) <(seen)- meta:source={SVC_GUID}"
                )
                assert len(await core.nodes(f"inet:dns:rev=(8.8.8.8, {fqdn})")) == 1
            assert (
                len(
                    await core.nodes(
                        "inet:dns:a=(shared.example.com, 8.8.8.8) <(seen)- meta:source:name=other"
                    )
                )
                == 1
            )

            # Real DNS records, InternetDB hostnames, and other nodes are kept.
            for ndef in dnsdomain:
                assert len(await core.nodes(f"{ndef[0]}=$v", opts={"vars": {"v": ndef[1]}})) == 1
            assert (
                len(await core.nodes("inet:dns:a=(vertex.link, 1.2.3.4) <(seen)- meta:source")) == 1
            )
            assert len(await core.nodes("inet:dns:a=(one.one.one.one, 1.1.1.1)")) == 1
            assert len(await core.nodes("inet:dns:a=(other.example.com, 8.8.8.8)")) == 1

            # A second run changes nothing.
            after = {n.ndef for n in await snapshot()}
            msgs = await core.stormlist("slib.shodan.admin.dns.cleanup --apply")
            self.stormIsInPrint("Deleted 0, unlinked 0, kept", msgs)
            assert {n.ndef for n in await snapshot()} == after

            # It's an admin command.
            user = await core.auth.addUser("user")
            await user.addRule((True, ("node",)))
            await user.addRule((True, USER_PERM))
            msgs = await core.stormlist(
                "slib.shodan.admin.dns.cleanup --apply", opts={"user": user.iden}
            )
            self.stormIsInErr("requires permission: slib.shodan.admin", msgs)

    async def test_dns_cleanup_refs(self):
        # Nodes another node refers to (by a prop, or by an edge other than the meta:source's
        # -(seen)>, even one from the meta:source) can't be deleted, so they're only unlinked.
        async with shodanSvc(self) as (core, svc, fake):
            await self._oldHost(core, "answer.example.com", "8.8.8.8")
            await core.nodes("[ inet:dns:answer=* :a=(answer.example.com, 8.8.8.8) ]")
            await self._oldHost(core, "refs.example.com", "8.8.8.8")
            await core.nodes(
                f"meta:source={SVC_GUID} [ +(refs)> {{ inet:dns:a=(refs.example.com, 8.8.8.8) }} ]"
            )
            await self._oldHost(core, "dns.google", "8.8.8.8")

            msgs = await core.stormlist("slib.shodan.admin.dns.cleanup")
            self.stormHasNoWarnErr(msgs)
            self.stormIsInPrint("unlink inet:dns:a=('answer.example.com', '8.8.8.8')", msgs)
            self.stormIsInPrint("unlink inet:dns:a=('refs.example.com', '8.8.8.8')", msgs)
            self.stormIsInPrint("Dry run: would delete 1, unlink 2, keep 0", msgs)

            msgs = await core.stormlist("slib.shodan.admin.dns.cleanup --apply")
            self.stormHasNoWarnErr(msgs)
            self.stormIsInPrint("Deleted 1, unlinked 2, kept 0", msgs)

            assert not await core.nodes("inet:dns:a=(dns.google, 8.8.8.8)")
            assert len(await core.nodes("inet:dns:answer:a=(answer.example.com, 8.8.8.8)")) == 1
            assert (
                len(
                    await core.nodes(
                        f"meta:source={SVC_GUID} -(refs)> inet:dns:a=(refs.example.com, 8.8.8.8)"
                    )
                )
                == 1
            )
            for fqdn in ("answer.example.com", "refs.example.com"):
                assert len(await core.nodes(f"inet:dns:a=({fqdn}, 8.8.8.8)")) == 1
                assert not await core.nodes(
                    f"inet:dns:a=({fqdn}, 8.8.8.8) <(seen)- meta:source={SVC_GUID}"
                )
                assert (
                    len(
                        await core.nodes(
                            f"meta:source={SVC_GUID} -(seen)> inet:dns:rev=(8.8.8.8, {fqdn})"
                        )
                    )
                    == 1
                )


class TestShodanStormPerms(s_tests.SynTest):
    """The package's perms are enforced, and API keys stay private."""

    async def _addUser(self, core, name, *perms):
        user = await core.auth.addUser(name)
        await user.setPasswd("secret")
        for perm in perms:
            await user.addRule((True, perm))
        return user.iden

    async def test_user_perms(self):
        async with shodanSvc(self) as (core, svc, fake):
            # A user doesn't need service.get, the privileged modules handle that.
            useriden = await self._addUser(core, "user", ("node",), USER_PERM)
            noperms = await self._addUser(core, "noperms", ("node",))

            msgs = await core.stormlist("slib.shodan.host --ip 8.8.8.8", opts={"user": useriden})
            self.stormHasNoErr(msgs)
            assert len(await core.nodes("inet:ipv4=8.8.8.8 -> inet:server")) == 2

            for query in ("slib.shodan.host --ip 8.8.8.8", "slib.shodan.info"):
                msgs = await core.stormlist(query, opts={"user": noperms})
                self.stormIsInErr("requires permission: slib.shodan.user", msgs)

            for query in (
                "slib.shodan.scan --ip 1.2.3.4",
                "slib.shodan.alert.list",
                "slib.shodan.admin.apikey foo",
                "slib.shodan.admin.request /org",
            ):
                msgs = await core.stormlist(query, opts={"user": useriden})
                self.stormIsInErr("requires permission", msgs)

            msgs = await core.stormlist(
                '$lib.service.get("slib.shodan").setApiKey(foo)', opts={"user": useriden}
            )
            self.stormIsInErr("must have permission service.get", msgs)

    async def test_scoped_perms(self):
        async with shodanSvc(self) as (core, svc, fake):
            scanner = await self._addUser(core, "scanner", ("slib", "shodan", "scan"))
            alerter = await self._addUser(core, "alerter", ("slib", "shodan", "alert"))
            admin = await self._addUser(core, "admin", ("slib", "shodan", "admin"))

            msgs = await core.stormlist("slib.shodan.scan --ip 1.2.3.4", opts={"user": scanner})
            self.stormHasNoErr(msgs)
            msgs = await core.stormlist("slib.shodan.alert.list", opts={"user": alerter})
            self.stormHasNoErr(msgs)
            msgs = await core.stormlist("slib.shodan.admin.apikey foo", opts={"user": admin})
            self.stormHasNoErr(msgs)
            assert svc.getApiKey() == "foo"

            msgs = await core.stormlist("slib.shodan.alert.list", opts={"user": scanner})
            self.stormIsInErr("requires permission", msgs)

    async def test_user_apikey(self):
        async with shodanSvc(self) as (core, svc, fake):
            visi = await self._addUser(core, "visi", ("node",), USER_PERM)
            other = await self._addUser(core, "other", ("node",), USER_PERM)

            msgs = await core.stormlist("slib.shodan.apikey", opts={"user": visi})
            self.stormIsInPrint("You don't have a Shodan API key set", msgs)

            msgs = await core.stormlist("slib.shodan.apikey visikey", opts={"user": visi})
            self.stormHasNoErr(msgs)
            self.stormIsInPrint("Saved your Shodan API key in vault shodan:visi", msgs)

            # The user's key is used for their own requests, but never for anyone else's.
            await core.nodes("slib.shodan.host --ip 8.8.8.8", opts={"user": visi})
            assert fake.last()["query"]["key"] == "visikey"
            await core.nodes("slib.shodan.host --ip 8.8.8.8", opts={"user": other})
            assert fake.last()["query"]["key"] == "testkey"

            # Another user can't pull the key out of the privileged module.
            msgs = await core.stormlist(
                "$lib.print($lib.import(slib.shodan.priv.user).userKey())", opts={"user": other}
            )
            self.stormIsInPrint("$lib.null", msgs)

            msgs = await core.stormlist("slib.shodan.apikey visikey2", opts={"user": visi})
            self.stormIsInPrint("Updated your Shodan API key", msgs)
            await core.nodes("slib.shodan.host --ip 8.8.8.8", opts={"user": visi})
            assert fake.last()["query"]["key"] == "visikey2"

            msgs = await core.stormlist("slib.shodan.apikey --clear", opts={"user": visi})
            self.stormIsInPrint("Deleted your Shodan API key", msgs)
            await core.nodes("slib.shodan.host --ip 8.8.8.8", opts={"user": visi})
            assert fake.last()["query"]["key"] == "testkey"
