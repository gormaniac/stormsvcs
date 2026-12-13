"""Pytests for the slib.shodan service's HTTP client, normalization, and Cell/Telepath methods."""

import asyncio
import base64
import hashlib
import json

import aiohttp
import aiohttp.web
import synapse.tests.utils as s_tests

from shodansvc import norm
from shodansvc.client import (
    NoApiKeyError,
    RateLimiter,
    ShodanApiError,
    ShodanClient,
    errMesg,
    normParam,
    normParams,
    scrubMesg,
)

from .fakeshodan import (
    CVE_LOG4SHELL,
    DNS_DOMAIN,
    EUVD_NO_CVE,
    FAVICON_B64,
    FAVICON_HASH,
    FORM_ROUTES,
    GHSA_LOG4SHELL,
    HISTORY_BANNERS,
    HOST_8888,
    HOST_HTTP,
    HOST_SSH,
    HTTP_REDIRECT_BODY,
    HTTP_ROBOTS,
    HTTP_SECURITYTXT,
    HTTP_SITEMAP,
    INTERNETDB_1111,
    SCANME_HTML,
    SCANME_HTML_HASH,
    SSH_KEY_B64,
    FakeShodan,
    shodanSvc,
)

# (ShodanSvc method, args, kwargs, HTTP method, path, expected query params)
ENDPOINTS = (
    (
        "host",
        ("8.8.8.8",),
        {"history": True},
        "GET",
        "/api/shodan/host/8.8.8.8",
        {"history": "true", "minify": "false"},
    ),
    (
        "count",
        ("nginx",),
        {"facets": "port,country:5"},
        "GET",
        "/api/shodan/host/count",
        {"query": "nginx", "facets": "port,country:5"},
    ),
    (
        "search",
        ("nginx",),
        {"page": 2, "fields": ["ip_str", "port"]},
        "GET",
        "/api/shodan/host/search",
        {"query": "nginx", "page": "2", "fields": "ip_str,port"},
    ),
    ("searchFacets", (), {}, "GET", "/api/shodan/host/search/facets", {}),
    ("searchFilters", (), {}, "GET", "/api/shodan/host/search/filters", {}),
    (
        "searchTokens",
        ("nginx port:80",),
        {},
        "GET",
        "/api/shodan/host/search/tokens",
        {"query": "nginx port:80"},
    ),
    ("ports", (), {}, "GET", "/api/shodan/ports", {}),
    ("protocols", (), {}, "GET", "/api/shodan/protocols", {}),
    ("services", (), {}, "GET", "/api/shodan/services", {}),
    (
        "scan",
        (["1.2.3.4", "5.6.7.0/24"],),
        {"force": True},
        "POST",
        "/api/shodan/scan",
        {"ips": "1.2.3.4,5.6.7.0/24", "force": "true"},
    ),
    (
        "scan",
        ({"1.2.3.4": [[443, "https"]]},),
        {},
        "POST",
        "/api/shodan/scan",
        {"ips": '{"1.2.3.4": [[443, "https"]]}'},
    ),
    (
        "scanInternet",
        (8443, "https"),
        {},
        "POST",
        "/api/shodan/scan/internet",
        {"port": "8443", "protocol": "https"},
    ),
    ("scans", (), {"page": 3}, "GET", "/api/shodan/scans", {"page": "3"}),
    ("scanStatus", ("SCAN1",), {}, "GET", "/api/shodan/scan/SCAN1", {}),
    ("alertCreate", ("corp", ["1.2.3.0/24"]), {"expires": 60}, "POST", "/api/shodan/alert", {}),
    ("alertEdit", ("ALERT1", ["1.2.3.0/24"]), {}, "POST", "/api/shodan/alert/ALERT1", {}),
    ("alertInfo", (), {}, "GET", "/api/shodan/alert/info", {"include_expired": "true"}),
    ("alertInfo", (), {"aid": "ALERT1"}, "GET", "/api/shodan/alert/ALERT1/info", {}),
    ("alertDelete", ("ALERT1",), {}, "DELETE", "/api/shodan/alert/ALERT1", {}),
    ("alertTriggers", (), {}, "GET", "/api/shodan/alert/triggers", {}),
    (
        "alertTriggerEnable",
        ("ALERT1", "new_service"),
        {},
        "PUT",
        "/api/shodan/alert/ALERT1/trigger/new_service",
        {},
    ),
    (
        "alertTriggerDisable",
        ("ALERT1", "new_service"),
        {},
        "DELETE",
        "/api/shodan/alert/ALERT1/trigger/new_service",
        {},
    ),
    (
        "alertTriggerIgnore",
        ("ALERT1", "open_database", "1.2.3.4:9200"),
        {},
        "PUT",
        "/api/shodan/alert/ALERT1/trigger/open_database/ignore/1.2.3.4:9200",
        {},
    ),
    (
        "alertTriggerUnignore",
        ("ALERT1", "open_database", "1.2.3.4:9200"),
        {},
        "DELETE",
        "/api/shodan/alert/ALERT1/trigger/open_database/ignore/1.2.3.4:9200",
        {},
    ),
    (
        "alertNotifierAdd",
        ("ALERT1", "default"),
        {},
        "PUT",
        "/api/shodan/alert/ALERT1/notifier/default",
        {},
    ),
    (
        "alertNotifierDel",
        ("ALERT1", "default"),
        {},
        "DELETE",
        "/api/shodan/alert/ALERT1/notifier/default",
        {},
    ),
    ("notifiers", (), {}, "GET", "/api/notifier", {}),
    ("notifierProviders", (), {}, "GET", "/api/notifier/provider", {}),
    (
        "notifierCreate",
        ("slack", {"webhook_url": "https://x"}),
        {"desc": "soc"},
        "POST",
        "/api/notifier",
        {"provider": "slack", "description": "soc", "webhook_url": "https://x"},
    ),
    ("notifierGet", ("NOTIF1",), {}, "GET", "/api/notifier/NOTIF1", {}),
    (
        "notifierEdit",
        ("NOTIF1", {"to": "a@b.c"}),
        {},
        "PUT",
        "/api/notifier/NOTIF1",
        {"to": "a@b.c"},
    ),
    ("notifierDelete", ("NOTIF1",), {}, "DELETE", "/api/notifier/NOTIF1", {}),
    (
        "queries",
        (),
        {"sort": "votes", "order": "asc"},
        "GET",
        "/api/shodan/query",
        {"page": "1", "sort": "votes", "order": "asc"},
    ),
    (
        "queriesSearch",
        ("webcam",),
        {},
        "GET",
        "/api/shodan/query/search",
        {"query": "webcam", "page": "1"},
    ),
    ("queriesTags", (), {"size": 5}, "GET", "/api/shodan/query/tags", {"size": "5"}),
    ("datasets", (), {}, "GET", "/api/shodan/data", {}),
    ("datasetFiles", ("raw-daily",), {}, "GET", "/api/shodan/data/raw-daily", {}),
    ("org", (), {}, "GET", "/api/org", {}),
    (
        "orgMemberAdd",
        ("visi",),
        {"notify": False},
        "PUT",
        "/api/org/member/visi",
        {"notify": "false"},
    ),
    ("orgMemberDel", ("visi",), {}, "DELETE", "/api/org/member/visi", {}),
    ("profile", (), {}, "GET", "/api/account/profile", {}),
    ("apiInfo", (), {}, "GET", "/api/api-info", {}),
    ("myip", (), {}, "GET", "/api/tools/myip", {}),
    ("httpHeaders", (), {}, "GET", "/api/tools/httpheaders", {}),
    (
        "dnsDomain",
        ("vertex.link",),
        {"history": True, "rtype": "A"},
        "GET",
        "/api/dns/domain/vertex.link",
        {"history": "true", "type": "A", "page": "1"},
    ),
    (
        "dnsResolve",
        (["vertex.link", "google.com"],),
        {},
        "GET",
        "/api/dns/resolve",
        {"hostnames": "vertex.link,google.com"},
    ),
    ("dnsReverse", (["8.8.8.8"],), {}, "GET", "/api/dns/reverse", {"ips": "8.8.8.8"}),
    (
        "trendsSearch",
        ("product:openssh",),
        {"facets": "version"},
        "GET",
        "/trends/api/v1/search",
        {"query": "product:openssh", "facets": "version"},
    ),
    ("trendsFacets", (), {}, "GET", "/trends/api/v1/search/facets", {}),
    ("trendsFilters", (), {}, "GET", "/trends/api/v1/search/filters", {}),
    ("internetdb", ("1.1.1.1",), {}, "GET", "/internetdb/1.1.1.1", {}),
    ("cve", ("cve-2021-44228",), {}, "GET", "/cvedb/cve/CVE-2021-44228", {}),
    (
        "cves",
        (),
        {"product": "log4j", "is_kev": True, "sort_by_epss": True},
        "GET",
        "/cvedb/cves",
        {"product": "log4j", "is_kev": "true", "sort_by_epss": "true"},
    ),
    ("cpes", ("nginx",), {"limit": 5}, "GET", "/cvedb/cpes", {"product": "nginx", "limit": "5"}),
    (
        "cves",
        (),
        {"product": "log4j", "count": True},
        "GET",
        "/cvedb/cves",
        {"product": "log4j", "count": "true"},
    ),
    ("ghsa", ("GHSA-JFH8-C2JP-5V3Q",), {}, "GET", "/cvedb/ghsa/GHSA-JFH8-C2JP-5V3Q", {}),
    ("euvd", ("euvd-2099-0001",), {}, "GET", "/cvedb/euvd/EUVD-2099-0001", {}),
    ("rawRequest", ("get", "shodan/ports"), {}, "GET", "/api/shodan/ports", {}),
)

# APIs that don't take an API key.
KEYLESS = ("/internetdb/", "/cvedb/")


class TestNorm(s_tests.SynTest):
    """Tests for shodansvc.norm."""

    def test_norm_cpe(self):
        assert (
            norm.normCpe("cpe:2.3:a:f5:nginx:1.25.3") == "cpe:2.3:a:f5:nginx:1.25.3:*:*:*:*:*:*:*"
        )
        full = "cpe:2.3:a:apache:log4j:2.0:-:*:*:*:*:*:*"
        assert norm.normCpe(full) == full
        assert norm.normCpe("cpe:/a:cloudflare:cloudflare") == "cpe:/a:cloudflare:cloudflare"

    def test_norm_vulns(self):
        vulns = norm.normVulns(
            {"cve-2021-44228": {"cvss": 10.0, "verified": True, "summary": "x"}, "bad": {}}
        )
        assert vulns == [{"cve": "CVE-2021-44228", "cvss": 10.0, "verified": True, "summary": "x"}]
        assert norm.normVulns(["CVE-2023-44487"])[0]["cve"] == "CVE-2023-44487"
        assert norm.normVulns(None) == []

    def test_norm_softvers(self):
        # A real scanme.nmap.org banner: the product/version only belong on the matching application CPE.
        cpes = norm.normCpes(
            ["cpe:2.3:a:openbsd:openssh:6.6.1p1", "cpe:2.3:o:canonical:ubuntu_linux"]
        )
        assert norm.normSoftvers(cpes, "OpenSSH", "6.6.1p1 Ubuntu 2ubuntu2.13") == [
            {"cpe": cpes[0], "product": "OpenSSH", "version": "6.6.1p1 Ubuntu 2ubuntu2.13"},
            {"cpe": cpes[1], "product": None, "version": None},
        ]

        # A version-less CPE is shared by every version, so the product/version get their own entry.
        cpes = norm.normCpes(["cpe:2.3:a:f5:nginx", "cpe:2.3:o:linux:linux_kernel"])
        assert norm.normSoftvers(cpes, "nginx", "1.24.0") == [
            {"cpe": cpes[0], "product": None, "version": None},
            {"cpe": cpes[1], "product": None, "version": None},
            {"cpe": None, "product": "nginx", "version": "1.24.0"},
        ]

        # A shorter version of another product's CPE (OpenSSL 1.1) must not match nginx 1.18.0.
        cpes = norm.normCpes(["cpe:2.3:a:openssl:openssl:1.1", "cpe:2.3:a:f5:nginx:1.18.0"])
        assert norm.normSoftvers(cpes, "nginx", "1.18.0") == [
            {"cpe": cpes[0], "product": None, "version": None},
            {"cpe": cpes[1], "product": "nginx", "version": "1.18.0"},
        ]
        assert norm.normSoftvers(cpes[:1], "x", "1.1.0") == [
            {"cpe": cpes[0], "product": None, "version": None},
            {"cpe": None, "product": "x", "version": "1.1.0"},
        ]

        # CPE 2.3 escapes colons within a component.
        assert norm._cpeInfo(r"cpe:2.3:a:acme:foo\:bar:2.0:*:*:*:*:*:*:*") == ("a", "2.0")

        assert norm.normSoftvers(["cpe:/a:ntp:ntp:3"], "ntpd", "3") == [
            {"cpe": "cpe:/a:ntp:ntp:3", "product": "ntpd", "version": "3"},
        ]
        assert norm.normSoftvers([], "nginx", None) == [
            {"cpe": None, "product": "nginx", "version": None}
        ]
        assert norm.normSoftvers([], None, None) == []

    def test_tcp_ports(self):
        assert norm.tcpPorts(
            [22, 53, 80, 111, 123, 161, 443, 1900, 3671, 5353, "8080", 27015, None, "x", 70000, 22]
        ) == [
            22,
            80,
            111,
            443,
            8080,
        ]
        assert norm.tcpPorts(None) == []
        assert norm.normInternetDb({"ip": "1.1.1.1", "ports": [53, 80]})["tcp_ports"] == [80]

    def test_udp_ports(self):
        # SHODAN-04: the standard UDP ports are guessed to be UDP.
        assert norm.udpPorts([22, 53, "123", 161, 443, 5353, None, "x", 70000, 53]) == [
            53,
            123,
            161,
            5353,
        ]
        assert norm.udpPorts(None) == []
        idb = norm.normInternetDb({"ip": "1.1.1.1", "ports": [53, 80]})
        assert idb["udp_ports"] == [53]

    def test_norm_host(self):
        host = norm.normHost(HOST_8888)
        assert host["ip"] == "8.8.8.8"
        assert host["ports"] == [53, 443]
        # SHODAN-04: bare ports have no transport, so ports Shodan crawls over UDP aren't TCP.
        assert host["tcp_ports"] == [443]
        assert host["udp_ports"] == [53]
        assert host["location"]["country_code"] == "us"
        assert host["location"]["latlong"] == (37.4056, -122.0775)
        # The banner's detailed vuln replaces the host's bare CVE ID.
        assert host["vulns"] == [
            {"cve": "CVE-2021-44228", "cvss": 10.0, "verified": False, "summary": "Log4Shell"}
        ]
        assert len(host["banners"]) == 2

        https, dns = host["banners"]
        assert https["cpes"] == [
            "cpe:2.3:a:f5:nginx:1.25.3:*:*:*:*:*:*:*",
            "cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*",
        ]
        assert https["softvers"] == [
            {
                "cpe": "cpe:2.3:a:f5:nginx:1.25.3:*:*:*:*:*:*:*",
                "product": "nginx",
                "version": "1.25.3",
            },
            {
                "cpe": "cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*",
                "product": None,
                "version": None,
            },
        ]
        assert https["module"] == "https"
        assert https["http"]["title"] == "Google DNS"
        assert https["cert"]["sha256"] == "a" * 64
        assert https["cert"]["serial"] == format(1234567890, "x")
        assert https["cert"]["notbefore"] == "2026/09/01 00:00:00"
        assert https["cert"]["selfsigned"] is False
        assert dns["transport"] == "udp"
        assert dns["cert"] is None
        assert dns["http"] is None

    def test_norm_http_headers(self):
        text = (
            "HTTP/1.1 301 Moved Permanently\r\n"
            "Server: nginx\r\n"
            "DATE: Thu, 01 Oct 2026 12:00:00 GMT\r\n"
            "Set-Cookie: a=1\r\n"
            "Set-Cookie: b=2\r\n"
            "Set-Cookie: a=1\r\n"
            "X-Folded: one\r\n"
            "  two\r\n"
            "X-Empty:\r\n"
            "not a header\r\n"
            "Bad Name: x\r\n"
            "\r\n"
            "Body: not a header\r\n"
        )
        assert norm.normHttpHeaders(text) == [
            {"name": "server", "value": "nginx"},
            {"name": "set-cookie", "value": "a=1"},
            {"name": "set-cookie", "value": "b=2"},
            {"name": "x-folded", "value": "one two"},
            {"name": "x-empty", "value": ""},
        ]
        # Bare newlines work too, and non-HTTP banners have no headers.
        assert norm.normHttpHeaders("HTTP/1.0 200 OK\nServer: x\n") == [
            {"name": "server", "value": "x"}
        ]
        assert norm.normHttpHeaders("SSH-2.0-OpenSSH_8.9\r\nServer: x\r\n") == []
        assert norm.normHttpHeaders("") == []

        banner = norm.normBanner({"ip_str": "1.2.3.4", "port": 80, "data": text})
        assert banner["http_headers"] == norm.normHttpHeaders(text)

    def test_norm_banner_history(self):
        cut = norm.normBanner(HISTORY_BANNERS[3])
        assert (cut["data"], cut["scan"], cut["truncated"], cut["hash"]) == (
            "",
            "SCAN1",
            ["data", "http.html"],
            333,
        )
        assert cut["http_headers"] == []

        ssh = norm.normBanner(HISTORY_BANNERS[0])
        assert (ssh["id"], ssh["crawler"], ssh["scan"], ssh["truncated"]) == (
            "hist-1",
            "crawler-a",
            None,
            [],
        )
        assert ssh["data"] == "SSH-2.0-OpenSSH_8.9p1"

        # Shodan documents the region in two places.
        assert norm.normBanner({"_shodan": {"region": "eu"}})["region"] == "eu"
        assert norm.normBanner({"_shodan": {"options": {"region": "na"}}})["region"] == "na"

    def test_norm_banner_not_truncated(self):
        # Long banners are kept whole, so a hash of the inet:banner:text matches Shodan's hash.
        text = "x" * 100_000 + "\r\n"
        banner = norm.normBanner({"ip_str": "1.2.3.4", "port": 1, "data": text})
        assert banner["data"] == text
        assert banner["transport"] == "tcp"

    def test_norm_http(self):
        page, empty = (norm.normBanner(b)["http"] for b in HOST_HTTP["data"])

        assert page["url"] == "http://www.example.com:8080/"
        assert page["host"] == "www.example.com"
        assert page["path"] == "/"
        assert page["status"] == 200
        assert page["reason"] == "OK"
        assert page["title"] == "Go ahead and ScanMe!"
        # The final response's headers, without the Date header.
        assert page["headers"] == [
            {"name": "server", "value": "Apache/2.4.7 (Ubuntu)"},
            {"name": "content-type", "value": "text/html; charset=utf-8"},
        ]

        files = {f["kind"]: f for f in page["files"]}
        assert list(files) == ["html", "robots", "securitytxt", "sitemap", "favicon", "redirect"]

        # The page is the response body, as UTF-8, so Shodan's html_hash matches it.
        html = files["html"]
        assert page["body"] == html
        byts = base64.b64decode(html["b64"])
        assert byts == SCANME_HTML.encode()
        assert norm.htmlHash(byts) == SCANME_HTML_HASH
        assert html["mime"] == "text/html"
        assert html["url"] == "http://www.example.com:8080/"
        assert html["name"] is None
        assert html["local"] is True
        assert html["size"] == len(byts)
        assert html["sha256"] == hashlib.sha256(byts).hexdigest()
        assert html["md5"] == hashlib.md5(byts).hexdigest()

        for kind, text, url, name, mime in (
            ("robots", HTTP_ROBOTS, "/robots.txt", "robots.txt", "text/plain"),
            (
                "securitytxt",
                HTTP_SECURITYTXT,
                "/.well-known/security.txt",
                "security.txt",
                "text/plain",
            ),
            ("sitemap", HTTP_SITEMAP, "/sitemap.xml", "sitemap.xml", "application/xml"),
        ):
            assert base64.b64decode(files[kind]["b64"]) == text.encode(), kind
            assert files[kind]["url"] == f"http://www.example.com:8080{url}"
            assert files[kind]["name"] == name
            assert files[kind]["mime"] == mime
            assert files[kind]["local"] is True

        # The favicon is decoded from Shodan's base64, and its type is sniffed from the bytes.
        favicon = files["favicon"]
        favbyts = base64.b64decode(favicon["b64"])
        assert favbyts == base64.b64decode(FAVICON_B64)
        assert norm.faviconHash(favbyts) == FAVICON_HASH
        assert favicon["mime"] == "image/png"
        assert favicon["name"] == "tiny-eyeicon.png"
        assert favicon["local"] is True

        # Each redirect Shodan followed is its own response, with its body as a file.
        assert len(page["redirects"]) == 1
        hop = page["redirects"][0]
        assert hop["url"] == f"http://{HOST_HTTP['ip_str']}:8080/"
        assert hop["host"] is None
        assert hop["status"] == 301
        assert hop["reason"] == "Moved Permanently"
        assert {"name": "location", "value": "http://www.example.com:8080/"} in hop["headers"]
        assert hop["body"] == files["redirect"]
        assert base64.b64decode(hop["body"]["b64"]) == HTTP_REDIRECT_BODY.encode()

        # The open directory's entries are URLs under the page's directory.
        assert page["listing"] == [
            "http://www.example.com:8080/linpeas.sh",
            "http://www.example.com:8080/tools/",
            "http://www.example.com:8080/notes%20%231.txt",
        ]

        # A favicon on another server isn't one this server returned, and an empty page isn't a file.
        assert empty["url"] == f"http://{HOST_HTTP['ip_str']}/"
        assert empty["host"] is None
        assert empty["status"] == 404
        assert empty["reason"] == "Not Found"
        assert empty["title"] is None
        assert empty["body"] is None
        assert empty["listing"] == []
        assert [(f["kind"], f["local"], f["url"]) for f in empty["files"]] == [
            ("favicon", False, "https://cdn.example.net/favicon.ico"),
        ]

    def test_norm_http_edges(self):
        def http(**info):
            banner = {"ip_str": "2001:db8::1", "port": 443, "ssl": {}, "http": info}
            return norm.normHttp(banner, info.pop("text", ""))

        assert norm.normHttp({"ip_str": "1.2.3.4", "port": 80}, "") is None
        assert norm.normHttp({"ip_str": "1.2.3.4", "port": 80, "http": {}}, "") is None

        # TLS servers are https, IPv6 hosts go in brackets, and the scheme's default port is left out.
        retn = http(status=200, location="/login?next=/")
        assert retn["url"] == "https://[2001:db8::1]/login?next=/"
        assert retn["path"] == "/login"
        assert retn["host"] is None
        # Without a status line, the status comes from Shodan's http.status alone.
        assert retn["status"] == 200 and retn["reason"] is None
        # Only an ssl field makes it https, Shodan's https modules scan plain HTTP servers too.
        banner = {"ip_str": "1.2.3.4", "port": 8880, "_shodan": {"module": "https-simple-new"}}
        banner["http"] = {"location": "/"}
        assert norm.normHttp(banner, "")["url"] == "http://1.2.3.4:8880/"
        # A full URL location is used as-is, and a relative one gets a leading slash.
        assert http(location="https://www.example.com/x")["url"] == "https://www.example.com/x"
        assert http(location="index.php")["url"] == "https://[2001:db8::1]/index.php"

        # The page's MIME type comes from its Content-Type, text/html without one.
        text = "HTTP/1.1 200 OK\r\nContent-Type: Application/JSON; charset=utf-8\r\n\r\n"
        assert http(html="{}", text=text)["body"]["mime"] == "application/json"
        text = "HTTP/1.1 200 OK\r\nContent-Type: bogus\r\n\r\n"
        assert http(html="<html></html>", text=text)["body"]["mime"] == "text/html"

        # Favicons are sniffed from their magic bytes, and image/x-icon otherwise.
        for byts, mime in (
            (b"\x00\x00\x01\x00rest", "image/x-icon"),
            (b"GIF89a...", "image/gif"),
            (b"\xff\xd8\xff\xe0", "image/jpeg"),
            (b"BMxxxx", "image/bmp"),
            (b"RIFF\x00\x00\x00\x00WEBPVP8 ", "image/webp"),
            (b'<?xml version="1.0"?><svg xmlns="http://www.w3.org/2000/svg"/>', "image/svg+xml"),
            (b"\x01\x02\x03", "image/x-icon"),
        ):
            favicon = {"data": base64.b64encode(byts).decode()}
            assert http(favicon=favicon)["files"][0]["mime"] == mime, byts

        # A favicon without a location came from this server, bad base64 is skipped, and a
        # favicon on this host but another port is on another server.
        assert http(favicon={"data": base64.b64encode(b"x").decode()})["files"][0]["local"] is True
        assert http(favicon={"data": "!!!notbase64"})["files"] == []
        favicon = {
            "data": base64.b64encode(b"x").decode(),
            "location": "https://[2001:db8::1]:8443/f.ico",
        }
        assert http(favicon=favicon)["files"][0]["local"] is False
        favicon["location"] = "https://[2001:db8::1]/f.ico"
        assert http(favicon=favicon)["files"][0]["local"] is True
        favicon["location"] = "https://[2001:db8::1]:bad/f.ico"
        assert http(favicon=favicon)["files"][0]["local"] is False

        # A listing's directory is the page's path, with or without a trailing slash, and entries
        # that are only slashes or not strings are skipped.
        banner = {"ip_str": "1.2.3.4", "port": 80, "http": {"location": "/pub?sort=name"}}
        banner["open_dir"] = {"data": {"a.sh": {}, "/b/": {}, "/": {}, "": {}}}
        assert norm.normHttp(banner, "")["listing"] == [
            "http://1.2.3.4/pub/a.sh",
            "http://1.2.3.4/pub/b/",
        ]
        banner["http"]["location"] = "/pub/"
        assert norm.normHttp(banner, "")["listing"][0] == "http://1.2.3.4/pub/a.sh"
        for opendir in (None, [], {"data": None}, {"data": ["a.sh"]}):
            banner["open_dir"] = opendir
            assert norm.normHttp(banner, "")["listing"] == [], opendir

        # Redirects without a body or a parseable response still record the URL.
        retn = http(
            redirects=[{"host": "www.example.com", "location": "/a", "data": "garbage"}, "bad"]
        )
        assert retn["redirects"] == [
            {
                "url": "https://www.example.com/a",
                "host": "www.example.com",
                "path": "/a",
                "status": None,
                "reason": None,
                "headers": [],
                "body": None,
            }
        ]
        # Bodies after a bare "\n\n" are found too.
        retn = http(redirects=[{"location": "/", "data": "HTTP/1.0 302 Found\n\nmoved"}])
        assert base64.b64decode(retn["redirects"][0]["body"]["b64"]) == b"moved"
        assert retn["redirects"][0]["status"] == 302

    def test_file_hash(self):
        # Real files with the hashes Shodan returned for them.
        favicon = base64.b64decode(FAVICON_B64)
        assert norm.faviconHash(favicon) == FAVICON_HASH
        assert norm.fileHash(favicon, "favicon") == FAVICON_HASH
        # Not a hash of the raw bytes, or of base64 without newlines.
        assert norm.murmur3(favicon) != FAVICON_HASH
        assert norm.murmur3(base64.b64encode(favicon)) != FAVICON_HASH

        assert norm.htmlHash(SCANME_HTML.encode()) == SCANME_HTML_HASH
        assert norm.fileHash(SCANME_HTML.encode(), "html") == SCANME_HTML_HASH

        # Expected values are from mmh3.hash() of bytes.
        assert norm.murmur3(b"") == 0
        assert norm.murmur3(b"\x00\xff\x10") == -109153956

        with self.raises(ValueError):
            norm.fileHash(b"foo", "nope")

    def test_banner_hash(self):
        # Expected values are from mmh3.hash(), which Shodan's banner hash matches.
        for text, expected in (
            ("", 0),
            ("a", 1009084850),
            ("foo", -156908512),
            ("Hello, world!", -1070186941),
            ("SSH-2.0-OpenSSH_8.9\r\n", -947078635),
        ):
            assert norm.bannerHash(text) == expected, text

        # A real banner and the hash Shodan returned for it.
        banner = HOST_SSH["data"][0]
        assert norm.bannerHash(banner["data"]) == banner["hash"]

    def test_norm_ssh_key(self):
        banner = norm.normBanner(HOST_SSH["data"][0])
        key = banner["ssh"]["pubkey"]

        b64 = "".join(SSH_KEY_B64.split())
        text = f"ssh-rsa {b64}\n"
        byts = text.encode()
        assert key == {
            "text": text,
            "algo": "ssh-rsa",
            "size": len(byts),
            "md5": hashlib.md5(byts).hexdigest(),
            "sha1": hashlib.sha1(byts).hexdigest(),
            "sha256": hashlib.sha256(byts).hexdigest(),
            "sha512": hashlib.sha512(byts).hexdigest(),
        }

        # Shodan's fingerprint is the MD5 of the key blob, so the base64 round trips.
        fprint = hashlib.md5(base64.b64decode(b64)).hexdigest()
        assert (
            ":".join(fprint[i : i + 2] for i in range(0, 32, 2))
            == HOST_SSH["data"][0]["ssh"]["fingerprint"]
        )

        # The algorithm comes from the key blob itself, over Shodan's "type".
        assert norm.normSshKey({"type": "ssh-dss", "key": SSH_KEY_B64})["algo"] == "ssh-rsa"

        # Falls back to Shodan's "type" when the blob doesn't start with an algorithm.
        junk = base64.b64encode(b"\xff\xff\xff\xffjunk").decode()
        assert norm.normSshKey({"type": "ssh-ed25519", "key": junk})["algo"] == "ssh-ed25519"

        assert norm.normSshKey({"key": junk}) is None
        assert norm.normSshKey({"type": "ssh-rsa", "key": "not base64!"}) is None
        assert norm.normSshKey({"type": "ssh-rsa"}) is None
        assert norm.normSshKey({"type": "ssh-rsa", "key": "  \n "}) is None

    def test_ssh_key_algo_edges(self):
        algo = norm._sshKeyAlgo
        ok = (7).to_bytes(4, "big") + b"ssh-rsa" + b"rest"
        assert algo(ok) == "ssh-rsa"
        assert algo(b"\x00\x00") is None  # too short for the size
        assert algo((0).to_bytes(4, "big")) is None  # empty name
        assert algo((65).to_bytes(4, "big") + b"a" * 65) is None  # too long
        assert algo((7).to_bytes(4, "big") + b"ssh") is None  # truncated
        assert algo((3).to_bytes(4, "big") + b"\xff\xfe\xfd") is None  # not ASCII
        assert algo((3).to_bytes(4, "big") + b"a b") is None  # not printable

    def test_cert_time(self):
        assert norm._certTime("20240102030405Z") == "2024/01/02 03:04:05"
        assert norm._certTime("2024010203") is None
        assert norm._certTime(None) is None
        assert norm._certTime("") is None

    def test_norm_internetdb(self):
        host = norm.normInternetDb(INTERNETDB_1111)
        assert host["ip"] == "1.1.1.1"
        assert host["banners"] == []
        assert host["cpes"] == ["cpe:/a:cloudflare:cloudflare"]
        assert host["vulns"][0]["cve"] == "CVE-2023-44487"

    def test_norm_dns(self):
        recs = norm.normDnsRecords(DNS_DOMAIN)
        assert recs[0] == {
            "fqdn": "vertex.link",
            "type": "A",
            "value": "1.2.3.4",
            "seen": "2026-10-01T00:00:00.000000",
        }
        assert recs[1]["fqdn"] == "www.vertex.link"

    def test_norm_cve(self):
        cve = norm.normCve(CVE_LOG4SHELL)
        assert cve["cve"] == "CVE-2021-44228"
        assert cve["kev"] is True
        assert cve["cpes"] == ["cpe:2.3:a:apache:log4j:2.0:-:*:*:*:*:*:*"]
        assert cve["aliases"] == []
        assert cve["cvss_scores"] == {"v2_0": 9.3, "v3_1": 10.0}

    def test_cvss_scores(self):
        # SHODAN-06: cvss_v3 is v3.0 or v3.1, and cvss is cvss_version's score, so cvss_version
        # picks the prop. Unversioned (and v4.0) scores are left out.
        scores = norm.cvssScores
        # CVEDB's own cvss_version is a number, and only ever 2.0, 3.0, or 4.0 (ex. 3.0 for
        # Log4Shell, which NVD scored with CVSS 3.1), so its 3.0 is "3.x" and goes in v3_1.
        assert scores({"cvss": 9.8, "cvss_version": 3.0, "cvss_v3": 9.8}) == {"v3_1": 9.8}
        assert scores({"cvss": 9.8, "cvss_version": 3, "cvss_v3": 9.8}) == {"v3_1": 9.8}
        # A string (EUVD) or vector version is exact.
        assert scores({"cvss": 9.8, "cvss_version": "3.0", "cvss_v3": 9.8}) == {"v3_0": 9.8}
        assert scores({"cvss": 9.8, "cvss_version": "CVSS:3.0/AV:N"}) == {"v3_0": 9.8}
        assert scores({"cvss": 9.8, "cvss_version": "3.1", "cvss_v3": 9.8}) == {"v3_1": 9.8}
        assert scores({"cvss": 7.5, "cvss_version": 2, "cvss_v2": 7.5}) == {"v2_0": 7.5}
        assert scores({"cvss": 7.5, "cvss_version": 2.0}) == {"v2_0": 7.5}
        # A v4.0 primary score: v3's minor version is unknown, and 2.x has no v4.0 prop.
        assert scores(
            {"cvss": 9.3, "cvss_version": 4.0, "cvss_v3": 9.8, "cvss_v4": 9.3, "cvss_v2": 5.0}
        ) == {"v2_0": 5.0}
        assert scores({"cvss": 9.8, "cvss_v3": 9.8}) == {}
        assert scores({"cvss": 9.8, "cvss_version": "nope"}) == {}
        assert scores({"cvss": 9.8, "cvss_version": True}) == {}
        assert scores({"cvss": None, "cvss_version": 3.1}) == {}
        assert scores({}) == {}

    def test_norm_advisory(self):
        ghsa = norm.normAdvisory(GHSA_LOG4SHELL)
        assert ghsa["cve"] == "CVE-2021-44228"
        assert ghsa["aliases"] == ["EUVD-2021-34768", "GHSA-JFH8-C2JP-5V3Q"]
        assert ghsa["cwes"] == ["CWE-20", "CWE-502"]
        assert ghsa["cvss_v3"] == 10.0
        # The linked CVE's CVEDB cvss_version of 3.0 is any v3.x (Log4Shell's is v3.1).
        assert ghsa["cvss_scores"] == {"v2_0": 9.3, "v3_1": 10.0}
        # GHSA references are {"type", "url"} dicts.
        assert "https://nvd.nist.gov/vuln/detail/CVE-2021-44228" in ghsa["references"]

        euvd = norm.normAdvisory(EUVD_NO_CVE)
        assert euvd["cve"] == ""
        assert euvd["aliases"] == ["EUVD-2099-0001"]
        assert euvd["summary"] == "A made up advisory without a CVE."
        assert euvd["cvss"] == 7.5
        assert euvd["cvss_scores"] == {"v3_1": 7.5}

        # An advisory without a CVE or a cvss_version: its CVSS vector says which version it is.
        ghsa = norm.normAdvisory(
            {
                "id": "GHSA-xxxx-xxxx-xxxx",
                "cvss": 8.1,
                "severity": [
                    {"type": "CVSS_V3", "score": "CVSS:3.0/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"}
                ],
            }
        )
        assert ghsa["cvss_scores"] == {"v3_0": 8.1}
        # Without either, the score is unversioned and left out.
        assert norm.normAdvisory({"id": "GHSA-yyyy-yyyy-yyyy", "cvss": 8.1})["cvss_scores"] == {}

        # CVEDB's GHSAs have no cvss, only GitHub's vectors, so the v3 base score is computed
        # from the vector (a temporal metric, ex. E:H, doesn't change it). A v4.0 vector is
        # skipped, Synapse 2.x has no prop for it.
        ghsa = norm.normAdvisory(
            {
                "id": "GHSA-zzzz-zzzz-zzzz",
                "severity": [
                    {
                        "type": "CVSS_V3",
                        "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N/E:U",
                    },
                    {
                        "type": "CVSS_V4",
                        "score": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
                    },
                ],
            }
        )
        assert ghsa["cvss"] == 7.5
        assert ghsa["cvss_scores"] == {"v3_1": 7.5}
        ghsa = norm.normAdvisory(
            {
                "id": "GHSA-zzzz-zzzz-zzzz",
                "severity": [
                    {"type": "CVSS_V3", "score": "CVSS:3.0/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"}
                ],
            }
        )
        assert ghsa["cvss_scores"] == {"v3_0": 8.1}
        # An invalid vector has no score.
        ghsa = norm.normAdvisory(
            {
                "id": "GHSA-zzzz-zzzz-zzzz",
                "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:X"}],
            }
        )
        assert ghsa["cvss_scores"] == {}


class TestClient(s_tests.SynTest):
    """Tests for shodansvc.client."""

    def test_norm_params(self):
        assert normParam(True) == "true"
        assert normParam(False) == "false"
        assert normParam(["a", 1]) == "a,1"
        assert normParam(3) == "3"
        assert normParams({"a": None, "b": True}) == {"b": "true"}
        assert normParams(None) == {}
        # Dicts (ex. POST /shodan/scan's {ip: [[port, protocol]]} "ips") are sent as JSON.
        assert normParam({"1.2.3.4": [[443, "https"]]}) == '{"1.2.3.4": [[443, "https"]]}'
        with self.raises(ShodanApiError):
            normParams("ips=1.2.3.4")

    def test_err_mesg(self):
        assert errMesg(404, {"error": "nope"}, "") == "nope"
        assert errMesg(404, {"detail": "Not Found"}, "") == "Not Found"
        # Shodan's 401s are an HTML page (bad key) or empty (the plan lacks the API, ex. streams).
        assert errMesg(401, None, "<html>").startswith("Shodan rejected the API key")
        assert errMesg(401, None, "").startswith("Shodan rejected the API key")
        # Ex. /org and /shodan/data on plans without them, which return an HTML page.
        assert errMesg(403, None, "<html>").startswith("Access denied")
        # The keyless APIs can't have key problems, ex. a WAF's 403 page.
        assert errMesg(403, None, "<html>", keyed=False) == "HTTP 403"
        assert errMesg(500, None, "") == "HTTP 500"
        assert errMesg(500, None, "plain error") == "plain error"
        # The Streaming API wraps an HTML error page in JSON.
        assert errMesg(
            401, {"error": "<html><title>401 Unauthorized</title></html>"}, ""
        ).startswith("Shodan rejected")

    def test_scrub_mesg(self):
        # URL query strings (where the key goes) are dropped, and any other copy of the key.
        mesg = "429, url='https://api.shodan.io/shodan/ports?key=s3cr+t&x=1' (key s3cr+t, s3cr%2Bt)"
        assert scrubMesg(mesg, "s3cr+t") == (
            "429, url='https://api.shodan.io/shodan/ports?<redacted>' (key <redacted>, <redacted>)"
        )
        assert scrubMesg("URL('http://h/p?key=abc')") == "URL('http://h/p?<redacted>')"
        assert scrubMesg("Cannot connect to host h:443") == "Cannot connect to host h:443"

    async def test_rate_limiter(self):
        limiter = RateLimiter(20)
        loop = asyncio.get_running_loop()
        start = loop.time()
        for _ in range(3):
            await limiter.wait()
        assert loop.time() - start >= 0.09

        # A rate of 0 disables limiting.
        await RateLimiter(0).wait()

    async def test_client_errors(self):
        async with FakeShodan() as fake, aiohttp.ClientSession() as sess:
            client = ShodanClient(sess, urls=fake.urls, rate=0)

            with self.raises(NoApiKeyError):
                await client.request("get", "/shodan/ports")

            with self.raises(ShodanApiError) as cm:
                await client.request("get", "/shodan/ports", apikey="badkey")
            assert cm.exception.code == 401
            assert cm.exception.mesg == "Invalid API key"

            with self.raises(ShodanApiError) as cm:
                await client.request("post", "/shodan/alert", apikey="key", json_data={}, form={})
            assert "both a JSON body and a form body" in cm.exception.mesg

            with self.raises(ShodanApiError) as cm:
                await client.request("get", "/shodan/host/10.0.0.1", apikey="key")
            assert cm.exception.code == 404
            assert "No information" in cm.exception.mesg

            with self.raises(ShodanApiError):
                await client.request("get", "/nope", base="nope")

            # Keyless APIs never send the key.
            await client.request("get", "/1.1.1.1", base="internetdb", apikey="key")
            assert "key" not in fake.last()["query"]

            # A 200 that contains an error is still an error.
            fake.routes[("GET", "/api/shodan/ports")] = (200, {"error": "Something broke"})
            with self.raises(ShodanApiError) as cm:
                await client.request("get", "/shodan/ports", apikey="key")
            assert cm.exception.mesg == "Something broke"

    async def test_client_retries_429(self):
        async with FakeShodan() as fake, aiohttp.ClientSession() as sess:
            client = ShodanClient(sess, urls=fake.urls, rate=0)

            calls = []

            def flaky(request):
                calls.append(1)
                if len(calls) == 1:
                    return (429, {"error": "Rate limit reached"})
                return (200, [22])

            fake.routes[("GET", "/api/shodan/ports")] = flaky
            assert await client.request("get", "/shodan/ports", apikey="key") == [22]
            assert len(calls) == 2

    async def test_client_connect_error(self):
        async with aiohttp.ClientSession() as sess:
            client = ShodanClient(sess, urls={"api": "http://127.0.0.1:1"}, rate=0)
            with self.raises(ShodanApiError) as cm:
                await client.request("get", "/shodan/ports", apikey="key")
            assert "Unable to connect" in cm.exception.mesg

    async def test_client_error_no_key(self):
        # aiohttp's error text can include the full URL, with the ?key= param, ex. a redirect loop.
        async with FakeShodan() as fake, aiohttp.ClientSession() as sess:
            client = ShodanClient(sess, urls=fake.urls, rate=0)

            def loop(request):
                return aiohttp.web.Response(status=302, headers={"Location": request.path_qs})

            fake.routes[("GET", "/api/shodan/ports")] = loop
            with self.raises(ShodanApiError) as cm:
                await client.request("get", "/shodan/ports", apikey="sekretkey")
            assert cm.exception.mesg.startswith("Unable to connect to Shodan (api):")
            assert "/shodan/ports" in cm.exception.mesg
            assert "sekretkey" not in cm.exception.mesg

    async def test_client_stream(self):
        async with FakeShodan() as fake, aiohttp.ClientSession() as sess:
            client = ShodanClient(sess, urls=fake.urls, rate=0)

            banners = [
                b async for b in client.stream("/shodan/banners", apikey="key", limit=0, timeout=5)
            ]
            assert [b["port"] for b in banners] == [443, 53]
            assert fake.last()["query"]["heartbeat"] == "false"

            banners = [
                b async for b in client.stream("/shodan/banners", apikey="key", limit=1, timeout=5)
            ]
            assert len(banners) == 1

    async def test_client_bad_json(self):
        # SHODAN-12: a 2xx that isn't JSON is an error, a 4xx that isn't JSON uses the status.
        async with FakeShodan() as fake, aiohttp.ClientSession() as sess:
            client = ShodanClient(sess, urls=fake.urls, rate=0)

            fake.routes[("GET", "/api/shodan/ports")] = aiohttp.web.Response(
                text="<html>oops</html>", status=200
            )
            with self.raises(ShodanApiError) as cm:
                await client.request("get", "/shodan/ports", apikey="key")
            assert cm.exception.mesg.startswith("Unable to parse the JSON response")
            assert cm.exception.code == 200

            fake.routes[("GET", "/api/shodan/ports")] = aiohttp.web.Response(
                text="<html>401</html>", status=401
            )
            with self.raises(ShodanApiError) as cm:
                await client.request("get", "/shodan/ports", apikey="key")
            assert cm.exception.mesg.startswith("Shodan rejected the API key")

            # An empty 200 is None.
            fake.routes[("GET", "/api/shodan/ports")] = aiohttp.web.Response(text="", status=200)
            assert await client.request("get", "/shodan/ports", apikey="key") is None

    async def test_client_stream_errors(self):
        # SHODAN-12: the Streaming API's error, quiet, and connection paths.
        async with FakeShodan() as fake, aiohttp.ClientSession() as sess:
            client = ShodanClient(sess, urls=fake.urls, rate=0)

            async def html401(request):
                return aiohttp.web.Response(
                    text="<html><title>401 Unauthorized</title></html>", status=401
                )

            fake.streamhandler = html401
            with self.raises(ShodanApiError) as cm:
                [b async for b in client.stream("/shodan/banners", apikey="key", timeout=5)]
            assert cm.exception.code == 401
            assert cm.exception.mesg.startswith("Shodan rejected the API key")

            async def jsonerr(request):
                return aiohttp.web.json_response({"error": "Invalid stream"}, status=404)

            fake.streamhandler = jsonerr
            with self.raises(ShodanApiError) as cm:
                [b async for b in client.stream("/shodan/banners", apikey="key", timeout=5)]
            assert (cm.exception.code, cm.exception.mesg) == (404, "Invalid stream")

            # A stream that goes quiet ends at the read timeout, keeping what was read. Lines
            # that aren't JSON are skipped.
            async def quiet(request):
                resp = aiohttp.web.StreamResponse(status=200)
                await resp.prepare(request)
                await resp.write(b"not json\n")
                await resp.write(json.dumps(HOST_8888["data"][0]).encode() + b"\n")
                await asyncio.sleep(5)
                return resp

            fake.streamhandler = quiet
            loop = asyncio.get_running_loop()
            start = loop.time()
            banners = [
                b async for b in client.stream("/shodan/banners", apikey="key", limit=0, timeout=1)
            ]
            assert [b["port"] for b in banners] == [443]
            assert loop.time() - start < 4

        # A connection error is a ShodanApiError.
        async with aiohttp.ClientSession() as sess:
            client = ShodanClient(sess, urls={"stream": "http://127.0.0.1:1"}, rate=0)
            with self.raises(ShodanApiError) as cm:
                [b async for b in client.stream("/shodan/banners", apikey="key", timeout=5)]
            assert "Unable to connect to the Shodan Streaming API" in cm.exception.mesg


class TestShodanSvc(s_tests.SynTest):
    """Tests for the ShodanSvc Cell and its Telepath API."""

    async def test_endpoints(self):
        async with shodanSvc(self) as (core, svc, fake):
            for name, args, kwargs, method, path, query in ENDPOINTS:
                await getattr(svc, name)(*args, **kwargs)

                req = fake.last()
                assert (req["method"], req["path"]) == (method, path), name
                # Shodan ignores query params on these, they must be sent in a form body.
                args_sent = req["form"] if (method, path) in FORM_ROUTES else req["query"]
                for key, valu in query.items():
                    assert args_sent.get(key) == valu, (name, key, req)
                    if (method, path) in FORM_ROUTES:
                        assert key not in req["query"], (name, key, req["query"])

                if path.startswith(KEYLESS):
                    assert "key" not in req["query"], name
                else:
                    assert req["query"]["key"] == "testkey", name

            assert fake.last("/api/shodan/alert")["json"] == {
                "name": "corp",
                "filters": {"ip": ["1.2.3.0/24"]},
                "expires": 60,
            }
            assert fake.last("/api/shodan/alert/ALERT1", "POST")["json"] == {
                "filters": {"ip": ["1.2.3.0/24"]}
            }

    async def test_count_ips(self):
        async with shodanSvc(self) as (core, svc, fake):
            counts = lambda: [r for r in fake.requests if r["path"] == "/api/shodan/host/count"]

            # The first call asks for the published max, learns the plan's limit, and retries.
            retn = await svc.countIps("product:nginx")
            assert retn == {
                "ips": ["8.8.8.8", "2001:4860:4860::8888", "1.2.3.4", "notanip"],
                "size": 1000,
                "limit": 1000,
                "full": False,
                "lowered": False,
                "facets": {},
            }
            assert [r["query"]["facets"] for r in counts()] == ["ip:131072", "ip:1000"]

            # The limit is cached for the key (by its hash), so later calls need one request.
            assert [limit for limit, _ in svc.facetlimits.values()] == [1000]
            assert "testkey" not in repr(svc.facetlimits)
            await svc.countIps("product:nginx")
            assert counts()[-1]["query"]["facets"] == "ip:1000"
            assert len(counts()) == 3

            # A size over the known limit is still asked for (the plan may have changed), then lowered.
            retn = await svc.countIps("product:nginx", size=5000)
            assert (retn["size"], retn["limit"], retn["lowered"]) == (1000, 1000, True)
            assert [r["query"]["facets"] for r in counts()[3:]] == ["ip:5000", "ip:1000"]

            # After a plan upgrade, a bigger size works and the old limit is forgotten.
            fake.facetlimit = 5120
            retn = await svc.countIps("product:nginx", size=5000)
            assert (retn["size"], retn["limit"], retn["lowered"]) == (5000, None, False)
            assert not svc.facetlimits
            await svc.countIps("product:nginx")
            assert [r["query"]["facets"] for r in counts()[-2:]] == ["ip:131072", "ip:5120"]
            fake.facetlimit = 1000

            # A learned limit expires, so the plan's limit is checked again.
            keyhash = next(iter(svc.facetlimits))
            svc.facetlimits[keyhash] = (5120, svc.facetlimits[keyhash][1] - 86401)
            retn = await svc.countIps("product:nginx")
            assert (retn["size"], retn["limit"]) == (1000, 1000)
            assert [r["query"]["facets"] for r in counts()[-2:]] == ["ip:131072", "ip:1000"]

            # A size that the IPs fill is full, and extra facets are returned (ip ones replaced).
            retn = await svc.countIps("product:nginx", size=2, facets="country, ip:9,nope")
            assert retn["ips"] == ["8.8.8.8", "2001:4860:4860::8888"]
            assert (retn["size"], retn["full"], retn["lowered"]) == (2, True, False)
            assert retn["facets"] == {
                "country": [{"value": "US", "count": 900}, {"value": "DE", "count": 100}][:5]
            }
            assert counts()[-1]["query"]["facets"] == "ip:2,country,nope"

            # Each key learns its own limit.
            fake.facetlimit = 3
            retn = await svc.countIps("product:nginx", apikey="otherkey", size=10)
            assert (retn["size"], retn["full"], retn["lowered"]) == (3, True, True)
            assert sorted(limit for limit, _ in svc.facetlimits.values()) == [3, 1000]

            # An extra facet over the limit isn't mistaken for the ip facet's limit.
            with self.raises(ShodanApiError) as cm:
                await svc.countIps("product:nginx", apikey="otherkey", facets="port:50")
            assert "limit: 3" in cm.exception.mesg

            with self.raises(ShodanApiError):
                await svc.countIps("product:nginx", size=0)

    async def test_alert_ignore_service(self):
        # SHODAN-07: the ignored service is a single "<ip>:<port>" path segment, so it can't
        # reach another endpoint (ex. /org/member/...) with the service's API key.
        async with shodanSvc(self) as (core, svc, fake):
            fake.routes[
                ("PUT", "/api/shodan/alert/ALERT1/trigger/new_service/ignore/2001:db8::1:443")
            ] = (
                200,
                {"success": True},
            )
            await svc.alertTriggerIgnore("ALERT1", "new_service", "2001:db8::1:443")
            assert (
                fake.last()["path"]
                == "/api/shodan/alert/ALERT1/trigger/new_service/ignore/2001:db8::1:443"
            )

            bad = (
                "1.2.3.4:80/../../../../org/member/visi",
                "../../../org/member/visi",
                "1.2.3.4/80",
                "1.2.3.4",
                "1.2.3.4:",
                "1.2.3.4:99999",
                "1.2.3.4:8a",
                "notanip:80",
                "1.2.3.4:80?x=1",
                "1.2.3.4:80#x",
                "..:80",
            )
            for meth in (svc.alertTriggerIgnore, svc.alertTriggerUnignore):
                for service in bad:
                    fake.requests.clear()
                    with self.raises(ShodanApiError) as cm:
                        await meth("ALERT1", "new_service", service)
                    assert "Invalid service" in cm.exception.mesg, service
                    assert not fake.requests, service

    async def test_scans_no_apikey(self):
        async with shodanSvc(self) as (core, svc, fake):
            fake.routes[("GET", "/api/shodan/scans")] = (
                200,
                {
                    "total": 1,
                    "matches": [{"id": "SCAN1", "status": "DONE", "api_key": "secretkey"}],
                },
            )
            fake.routes[("GET", "/api/shodan/scan/SCAN1")] = (
                200,
                {"id": "SCAN1", "status": "DONE", "count": 1, "api_key": "secretkey"},
            )
            assert "secretkey" not in repr(await svc.scans())
            assert "secretkey" not in repr(await svc.scanStatus("SCAN1"))
            assert (await svc.scans())["matches"][0]["id"] == "SCAN1"

    async def test_cvedb(self):
        async with shodanSvc(self) as (core, svc, fake):
            # CVEDB's short CPEs are padded.
            assert (await svc.cpes("nginx"))["cpes"] == ["cpe:2.3:a:f5:nginx:1.25.3:*:*:*:*:*:*:*"]

            # An empty body (or object) is no results, not an error.
            def empty(request):
                return aiohttp.web.Response(status=200)

            fake.routes[("GET", "/cvedb/cves")] = empty
            fake.routes[("GET", "/cvedb/cpes")] = empty
            assert await svc.cves(product="nope") == {"cves": []}
            assert await svc.cves(product="nope", count=True) == {"total": 0}
            assert await svc.cpes("nope") == {"cpes": []}
            assert await svc.cpes("nope", count=True) == {"total": 0}
            fake.routes[("GET", "/cvedb/cves")] = (200, {})
            assert await svc.cves(product="nope") == {"cves": []}

            # normVuln dispatches on the ID's prefix.
            assert (await svc.normVuln("cve-2021-44228"))["cve"] == "CVE-2021-44228"
            assert fake.last()["path"] == "/cvedb/cve/CVE-2021-44228"
            assert (await svc.normVuln("GHSA-jfh8-c2jp-5v3q"))["cve"] == "CVE-2021-44228"
            assert (await svc.normVuln("euvd-2099-0001"))["aliases"] == ["EUVD-2099-0001"]

    async def test_apikey_precedence(self):
        async with shodanSvc(self, apikey="confkey") as (core, svc, fake):
            await svc.ports()
            assert fake.last()["query"]["key"] == "confkey"

            await svc.setApiKey("storedkey")
            assert await svc.hasApiKey()
            await svc.ports()
            assert fake.last()["query"]["key"] == "storedkey"

            await svc.ports(apikey="userkey")
            assert fake.last()["query"]["key"] == "userkey"

            await svc.setApiKey(None)
            await svc.ports()
            assert fake.last()["query"]["key"] == "confkey"

        async with shodanSvc(self, apikey=None) as (core, svc, fake):
            assert not await svc.hasApiKey()
            with self.raises(NoApiKeyError):
                await svc.ports()

    async def test_search_genr_pages(self):
        async with shodanSvc(self) as (core, svc, fake):

            def paged(request):
                page = int(request.query["page"])
                matches = [
                    {"ip_str": f"1.1.1.{page}{i}", "port": 80}
                    for i in range(100 if page < 3 else 5)
                ]
                return (200, {"total": 205, "matches": matches})

            fake.routes[("GET", "/api/shodan/host/search")] = paged

            banners = [b async for b in svc.searchGenr("nginx", limit=0)]
            assert len(banners) == 205
            assert banners[0]["ip"] == "1.1.1.10"

            fake.requests.clear()
            banners = [b async for b in svc.searchGenr("nginx", limit=150)]
            assert len(banners) == 150
            assert len(fake.requests) == 2

            # SHODAN-09: Shodan ends deep paging with an error, not an empty page. Past the first
            # page that's the end of the results, other errors (or any on the first page) fail.
            def capped(request):
                if int(request.query["page"]) > 1:
                    return (400, {"error": "Search cursor too deep for your plan"})
                return paged(request)

            fake.routes[("GET", "/api/shodan/host/search")] = capped
            banners = [b async for b in svc.searchGenr("nginx", limit=0)]
            assert len(banners) == 100
            with self.raises(ShodanApiError):
                [b async for b in svc.searchGenr("nginx", limit=0, page=2)]

            for code in (401, 402, 429, 500, 503):

                def failing(request, code=code):
                    if int(request.query["page"]) > 1:
                        return (code, {"error": f"HTTP {code} error"})
                    return paged(request)

                fake.routes[("GET", "/api/shodan/host/search")] = failing
                with self.raises(ShodanApiError):
                    [b async for b in svc.searchGenr("nginx", limit=0)]

    async def test_directory_pages(self):
        async with shodanSvc(self) as (core, svc, fake):

            def paged(request):
                page = int(request.query["page"])
                matches = [
                    {
                        "title": f"t{page}{i}",
                        "query": f"port:{page}{i}",
                        "tags": ["iot"] if i == 0 else [],
                    }
                    for i in range(10 if page < 3 else 5)
                ]
                return (200, {"total": 25, "matches": matches})

            fake.routes[("GET", "/api/shodan/query")] = paged

            # Stops when the directory runs out, not at the pages asked for.
            data = await svc.queries(pages=10)
            assert (data["total"], len(data["matches"])) == (25, 25)
            assert [r["query"]["page"] for r in fake.requests] == ["1", "2", "3"]

            fake.requests.clear()
            data = await svc.queries(page=2, pages=1, sort="votes")
            assert [m["query"] for m in data["matches"]][:1] == ["port:20"]
            assert fake.requests[0]["query"]["sort"] == "votes"

            # Shodan's search works: its results, with no fallback.
            data = await svc.queriesSearch("webcam")
            assert (data["total"], data["fallback"]) == (1, None)

            # A 5xx from the search: the listed pages are matched on title, query, and tags.
            unavailable = (503, {"error": "Query search unavailable at the moment"})
            fake.routes[("GET", "/api/shodan/query/search")] = unavailable
            data = await svc.queriesSearch("IOT", pages=10)
            assert data["fallback"] == "Query search unavailable at the moment"
            assert [m["title"] for m in data["matches"]] == ["t10", "t20", "t30"]
            assert (data["total"], data["scanned"], data["directoryTotal"]) == (3, 25, 25)
            data = await svc.queriesSearch("PORT:21", pages=2)
            assert [m["query"] for m in data["matches"]] == ["port:21"]
            assert data["scanned"] == 20

            # Other errors are raised.
            fake.routes[("GET", "/api/shodan/query/search")] = (400, {"error": "Bad query"})
            with self.raises(ShodanApiError):
                await svc.queriesSearch("webcam")

    async def test_dns_domain_all_pages(self):
        async with shodanSvc(self) as (core, svc, fake):

            def paged(request):
                page = int(request.query["page"])
                return (
                    200,
                    {
                        "domain": "vertex.link",
                        "tags": [],
                        "subdomains": [f"s{page}"],
                        "more": page < 3,
                        "data": [{"subdomain": f"s{page}", "type": "A", "value": "1.2.3.4"}],
                    },
                )

            fake.routes[("GET", "/api/dns/domain/vertex.link")] = paged

            data = await svc.dnsDomainAll("vertex.link", maxpages=0)
            assert data["subdomains"] == ["s1", "s2", "s3"]
            assert len(data["records"]) == 3
            assert data["more"] is False

            data = await svc.dnsDomainAll("vertex.link", maxpages=2)
            assert data["more"] is True

    async def test_stream_kinds(self):
        async with shodanSvc(self) as (core, svc, fake):
            banners = [
                b async for b in svc.stream("asn", values=["AS15169", "13335"], limit=0, timeout=5)
            ]
            assert len(banners) == 2
            assert fake.last()["path"] == "/stream/shodan/asn/AS15169,13335"

            [b async for b in svc.stream("custom", query="port:22", limit=1)]
            assert fake.last()["path"] == "/stream/shodan/custom"
            assert fake.last()["query"]["query"] == "port:22"

            [b async for b in svc.stream("alert", aid="ALERT1", limit=1)]
            assert fake.last()["path"] == "/stream/shodan/alert/ALERT1"

            for kwargs in ({"kind": "nope"}, {"kind": "ports"}, {"kind": "custom"}):
                with self.raises(ShodanApiError):
                    [b async for b in svc.stream(**kwargs)]

    async def test_telepath_redact(self):
        # Error messages returned to Storm never include the stored or configured API key.
        async with shodanSvc(self, apikey="conf+key") as (core, svc, fake):
            await svc.setApiKey("storedkey")
            fake.routes[("GET", "/api/shodan/ports")] = (
                400,
                {"error": "Bad keys storedkey conf+key conf%2Bkey"},
            )
            async with svc.getLocalProxy() as prox:
                retn = await prox.ports()
                assert retn["status"] is False
                assert retn["mesg"] == "Bad keys <redacted> <redacted> <redacted>"

    async def test_telepath_retn(self):
        async with shodanSvc(self) as (core, svc, fake):
            async with svc.getLocalProxy() as prox:
                retn = await prox.ports()
                # Telepath (msgpack) returns lists as tuples.
                assert retn == {"status": True, "mesg": "", "data": (22, 80, 443)}

                retn = await prox.host("10.0.0.1")
                assert retn["status"] is False
                assert "No information" in retn["mesg"]

                retn = await prox.bannerHash("foo")
                assert retn == {"status": True, "mesg": "", "data": -156908512}

                html = SCANME_HTML.encode()
                retn = await prox.fileHash([html[:1000], html[1000:]], "html")
                assert retn == {"status": True, "mesg": "", "data": SCANME_HTML_HASH}
                retn = await prox.fileHash([b"foo"], "nope")
                assert retn["status"] is False
                assert "Unknown file hash kind" in retn["mesg"]

                retn = await prox.setApiKey("newkey")
                assert retn["status"] is True
                assert (await prox.hasApiKey())["data"] is True

                items = [i async for i in prox.searchGenr("nginx")]
                assert [i["status"] for i in items] == [True, True]

                fake.routes[("GET", "/api/shodan/host/search")] = (
                    401,
                    {"error": "Invalid API key"},
                )
                items = [i async for i in prox.searchGenr("nginx")]
                assert items == [{"status": False, "mesg": "Invalid API key", "data": None}]

                items = [i async for i in prox.stream("banners", limit=1)]
                assert items[0]["data"]["port"] == 443
