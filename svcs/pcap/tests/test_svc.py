"""Pytests for the slib.pcap service (PcapSvc) and its Telepath API."""

import asyncio
import gzip
import hashlib
import pathlib

import synapse.exc as s_exc
import synapse.tests.utils as s_tests
from stormlibpp.testing import assertMainHelp, assertVersionsMatch

import pcapsvc
from pcapsvc import PcapSvc
from pcapsvc import tshark as p_tshark
from pcapsvc.defs import SVC_NAME

from . import pcapgen as g
from .engines import needs

SVCDIR = pathlib.Path(__file__).parent.parent


async def collect(genr) -> list:
    return [item async for item in genr]


def test_alertCommunityId():
    import ipaddress

    from pcapsvc import communityid as p_cid
    from pcapsvc.svc import alertCommunityId

    def ip(valu):
        return ipaddress.ip_address(valu).packed

    assert alertCommunityId("TCP", "1.2.3.4", "80", "5.6.7.8", 1024) == p_cid.communityId(
        6, ip("1.2.3.4"), ip("5.6.7.8"), 80, 1024
    )
    # Snort reports the ICMP type and code in the port fields, and the flows' ICMP Community
    # IDs hash them, so an echo alert (either direction) matches its flow.
    assert alertCommunityId("icmp", "10.0.0.1", 8, "1.1.1.1", 0) == p_cid.communityId(
        1, ip("10.0.0.1"), ip("1.1.1.1"), 8, 0
    )
    assert alertCommunityId("icmp", "1.1.1.1", 0, "10.0.0.1", None) == p_cid.communityId(
        1, ip("10.0.0.1"), ip("1.1.1.1"), 8, 0
    )
    assert alertCommunityId("icmp", "10.0.0.1", None, "1.1.1.1", None) is None
    assert alertCommunityId("gre", "10.0.0.1", None, "10.0.0.2", None) == p_cid.communityId(
        47, ip("10.0.0.1"), ip("10.0.0.2")
    )
    assert alertCommunityId("nope", "10.0.0.1", 1, "10.0.0.2", 2) is None
    assert alertCommunityId("tcp", "not-an-ip", 1, "10.0.0.2", 2) is None


class SvcProx:
    """Calls the service's Telepath API (the test helpers only give a Cortex proxy)."""

    def __init__(self, svc: PcapSvc) -> None:
        self.svc = svc

    async def flows(self, *args, **kwargs):
        async with self.svc.getLocalProxy() as prox:
            async for item in prox.flows(*args, **kwargs):
                yield item

    async def call(self, name, *args, **kwargs):
        async with self.svc.getLocalProxy() as prox:
            return await getattr(prox, name)(*args, **kwargs)

    async def upload(self, byts: bytes, kind: str = "capture", size: int = 7) -> str:
        """Stream a file to the service in small chunks, returning the upload's ID."""

        retn = await self.call("uploadStart", kind=kind)
        assert retn["status"], retn
        for off in range(0, len(byts), size):
            chunk = await self.call("uploadChunk", retn["data"], byts[off : off + size])
            assert chunk["status"], chunk
        return retn["data"]


class TestPcapSvc(s_tests.SynTest):
    def test_readmes_match(self):
        # The package's README (shown in the Cortex) is a copy of the service's README.
        pkgreadme = SVCDIR / "src" / "pcapsvc" / "pkgproto" / "README.md"
        assert pkgreadme.read_text() == (SVCDIR / "README.md").read_text(), (
            "Copy README.md to src/pcapsvc/pkgproto/README.md"
        )

    def test_versions_match(self):
        # The version lives in pyproject.toml (the image tag), __init__.py, the package yaml,
        # and the service's uv.lock entry.
        assert assertVersionsMatch(SVCDIR) == pcapsvc.__version__

    def test_main_help(self):
        assertMainHelp("pcapsvc")

    async def test_api_unexpected_error(self):
        # An error that isn't one of the service's own reaches Storm as status=False, not as a
        # raw exception, from wrapped methods, wrapped generators, and hand-written methods.
        async with self.getTestCell(PcapSvc, conf=NOENGINES) as svc:

            async def boom(*args, **kwargs):
                raise RuntimeError("boom")

            async def boomGenr(*args, **kwargs):
                raise RuntimeError("boom")
                yield None

            def boomSync(*args, **kwargs):
                raise RuntimeError("boom")

            svc.status = boom
            svc.feedChanges = boomGenr
            svc.flows = boomGenr
            svc.checkNetVars = boomSync
            prox = SvcProx(svc)
            want = {"status": False, "mesg": "Unexpected error: RuntimeError: boom", "data": None}
            with self.getLoggerStream("stormlibpp.svc") as stream:
                self.eq(want, await prox.call("status"))
            stream.seek(0)
            assert "Unexpected error in PcapCellApi.status." in stream.read()
            async with svc.getLocalProxy() as tprox:
                self.eq([want], await collect(tprox.feedChanges("x", "0" * 32)))
            self.eq([want], await collect(prox.flows("0" * 64)))
            self.eq(want, await prox.call("checkNetVars", {}))

            # The service's own errors still keep their message.
            retn = await prox.call("feedDel", "nope")
            self.eq({"status": False, "mesg": "Unknown feed: nope", "data": None}, retn)

    async def test_api_redacts_feed_secrets(self):
        # Feed URLs are sent with their secrets filled in, so an unexpected error that carries
        # one (ex. from aiohttp) has every secret value, plain or URL-quoted, scrubbed.
        secrets = {
            "talos:oinkcode": {"value": "s3cr3t/code", "hosts": ["www.snort.org"]},
            "et:pro": {"value": "etpro", "hosts": ["rules.emergingthreats.net"]},
        }
        conf = {**NOENGINES, "pcap:feeds:secrets": secrets}
        async with self.getTestCell(PcapSvc, conf=conf) as svc:
            url = "https://www.snort.org/rules?oinkcode=s3cr3t%2Fcode&raw=s3cr3t/code&et=etpro"

            async def boom(*args, **kwargs):
                raise RuntimeError(f"Cannot connect to {url}")

            async def boomGenr(*args, **kwargs):
                raise RuntimeError(f"Cannot connect to {url}")
                yield None

            svc.feedPull = boom
            svc.flows = boomGenr
            prox = SvcProx(svc)
            want = (
                "Unexpected error: RuntimeError: Cannot connect to https://www.snort.org/rules"
                "?oinkcode=${talos:oinkcode}&raw=${talos:oinkcode}&et=${et:pro}"
            )
            retn = await prox.call("feedPull", "x")
            self.eq({"status": False, "mesg": want, "data": None}, retn)
            self.eq(
                [{"status": False, "mesg": want, "data": None}], await collect(prox.flows("0" * 64))
            )

    async def test_svc_starts(self):
        async with self.getTestCoreProxSvc(PcapSvc) as (core, _, svc):
            msgs = await core.stormlist("service.list")
            self.stormIsInPrint(f"true (svc) ({SVC_NAME} @ {pcapsvc.__version__})", msgs)

            assert "slib.pcap.flows" in core.stormcmds
            for cmd in (
                "slib.pcap.status",
                "slib.pcap.sync",
                "slib.pcap.rule.add",
                "slib.pcap.rule.check",
                "slib.pcap.admin.feed",
                "slib.pcap.admin.decode",
            ):
                assert cmd in core.stormcmds
            for mod in (
                "slib.pcap.lib",
                "slib.pcap.model",
                "slib.pcap.util",
                "slib.pcap.priv.user",
                "slib.pcap.priv.rules",
                "slib.pcap.priv.sync",
                "slib.pcap.priv.admin",
            ):
                assert mod in core.stormmods
                self.stormHasNoErr(await core.stormlist(f"$mod = $lib.import({mod})"))

            # The add event creates the service's meta:source and the sync cron job.
            self.len(1, await core.nodes("meta:source:name=slib.pcap"))
            iden = await core.callStorm('return($lib.globals.get("slib:pcap:cron"))')
            assert iden
            crons = await core.callStorm("return($lib.cron.list())")
            assert [c["iden"] for c in crons if c["iden"] == iden] == [iden]

            status = (await SvcProx(svc).call("status"))["data"]
            assert set(status) == {"engines", "sandbox", "axon", "rules"}
            assert set(status["engines"]) == {"suricata", "snort", "tshark"}
            assert status["axon"] is False
            assert (await SvcProx(svc).call("hasAxon"))["data"] is False

    async def test_flows(self):
        async with self.getTestAxon() as axon:
            _, sha = await axon.put(g.pcap(g.session()))
            _, gzsha = await axon.put(gzip.compress(g.pcap(g.session())))
            _, notpcap = await axon.put(b"definitely not a pcap")
            conf = {"axon:url": axon.getLocalUrl()}
            async with self.getTestCoreProxSvc(PcapSvc, ssvc_conf=conf) as (_, _, svc):
                prox = SvcProx(svc)

                retns = await collect(prox.flows(sha.hex()))
                assert all(r["status"] for r in retns)
                summary = retns[0]["data"]["summary"]
                assert summary["sha256"] == sha.hex()
                assert summary["size"] == len(g.pcap(g.session()))
                assert summary["flows"] == 4
                flows = [r["data"]["flow"] for r in retns[1:]]
                assert len(flows) == 4

                # Idens are tied to the capture's SHA-256.
                flows2 = [r["data"]["flow"] for r in (await collect(prox.flows(gzsha.hex())))[1:]]
                assert not {f["iden"] for f in flows} & {f["iden"] for f in flows2}

                # file:bytes style values and upper case are fine.
                retns = await collect(prox.flows(f"sha256:{sha.hex().upper()}"))
                assert retns[0]["status"] and retns[0]["data"]["summary"]["sha256"] == sha.hex()

                # Options.
                retns = await collect(prox.flows(sha.hex(), timeout=0, limit=1, handshake=0))
                assert len(retns) == 2
                assert retns[0]["data"]["summary"]["limited"]
                assert retns[1]["data"]["flow"]["src"]["handshake"] is None

                # The limit is capped by the config.
                svc.conf["pcap:limit"] = 2
                retns = await collect(prox.flows(sha.hex(), limit=100))
                assert len(retns) == 3
                retns = await collect(prox.flows(sha.hex()))
                assert len(retns) == 3
                svc.conf["pcap:limit"] = 100000

                # Errors.
                missing = hashlib.sha256(b"missing").hexdigest()
                for args, kwargs, mesg in (
                    (("nope",), {}, "Invalid SHA-256: nope"),
                    ((missing,), {}, f"file:bytes:sha256={missing} is not in the Axon."),
                    ((notpcap.hex(),), {}, "The file is not a pcap or pcapng file"),
                    ((sha.hex(),), {"timeout": -1}, "Invalid timeout -1"),
                    ((sha.hex(),), {"limit": "x"}, "Invalid limit 'x'"),
                    ((sha.hex(),), {"handshake": True}, "Invalid handshake True"),
                ):
                    retns = await collect(prox.flows(*args, **kwargs))
                    assert len(retns) == 1
                    assert not retns[0]["status"]
                    assert mesg in retns[0]["mesg"], retns[0]["mesg"]

                svc.conf["pcap:maxsize"] = 10
                retns = await collect(prox.flows(sha.hex()))
                assert not retns[0]["status"]
                assert "larger than the max size of 10 bytes" in retns[0]["mesg"]

                # Temp files are cleaned up.
                assert list(pathlib.Path(svc.tmpdir).iterdir()) == []

    async def test_axon_errors(self):
        async with self.getTestCoreProxSvc(PcapSvc) as (_, _, svc):
            prox = SvcProx(svc)
            sha = hashlib.sha256(b"x").hexdigest()
            retns = await collect(prox.flows(sha))
            assert not retns[0]["status"]
            assert retns[0]["mesg"] == "The service has no axon:url, the capture must be uploaded."
            retns = await collect(prox.flows(sha, keylogs=[sha], upload="x"))
            assert retns[0]["mesg"] == "The service has no axon:url, key logs must be uploaded."

            # An Axon that can't be reached.
            svc.axonurl = "tcp://127.0.0.1:1/axon"
            retns = await collect(prox.flows(sha))
            assert len(retns) == 1 and not retns[0]["status"]
            assert retns[0]["mesg"].startswith(f"Unable to read {sha}")

    async def test_axon_timeout(self):
        # A hung Axon download fails the run after pcap:axon:timeout.
        async with self.getTestAxon() as axon:
            _, sha = await axon.put(g.pcap(g.session()))
            conf = {"axon:url": axon.getLocalUrl(), "pcap:axon:timeout": 1}
            async with self.getTestCoreProxSvc(PcapSvc, ssvc_conf=conf) as (_, _, svc):
                prox = SvcProx(svc)

                async def get(sha256, *args, **kwargs):
                    await asyncio.sleep(30)
                    yield b""

                axon.get = get
                retns = await collect(prox.flows(sha.hex()))
                assert not retns[0]["status"]
                assert retns[0]["mesg"] == (
                    "Downloading the capture and TLS key logs from the Axon took longer than "
                    "1 seconds (pcap:axon:timeout)."
                )
                assert list(pathlib.Path(svc.tmpdir).iterdir()) == []

    async def test_axon_file_vanishes(self):
        # A file deleted between the size check and the download.
        async with self.getTestAxon() as axon:
            _, sha = await axon.put(g.pcap(g.session()))
            conf = {"axon:url": axon.getLocalUrl()}
            async with self.getTestCoreProxSvc(PcapSvc, ssvc_conf=conf) as (_, _, svc):
                prox = SvcProx(svc)
                orig = axon.get

                async def get(sha256, *args, **kwargs):
                    await axon.del_(sha256)
                    async for byts in orig(sha256, *args, **kwargs):
                        yield byts

                axon.get = get
                retns = await collect(prox.flows(sha.hex()))
                assert not retns[0]["status"]
                assert "is not in the Axon" in retns[0]["mesg"]


DATA = pathlib.Path(__file__).parent / "data"
needsTshark = needs("tshark")


class TestPcapSvcUploads(s_tests.SynTest):
    async def test_uploads(self):
        # Without an Axon, Storm streams the capture (and key logs) to the service.
        data = g.pcap(g.session())
        sha = hashlib.sha256(data).hexdigest()
        async with self.getTestCoreProxSvc(PcapSvc) as (_, _, svc):
            prox = SvcProx(svc)
            iden = await prox.upload(data)
            retns = await collect(prox.flows(sha, upload=iden))
            assert all(r["status"] for r in retns), retns[0]
            summary = retns[0]["data"]["summary"]
            assert summary["size"] == len(data) and summary["flows"] == 4
            # Uploads are used once.
            assert iden not in svc.uploads
            retns = await collect(prox.flows(sha, upload=iden))
            assert retns[0]["mesg"] == f"Unknown upload: {iden}"

            # The upload's SHA-256 has to match.
            iden = await prox.upload(data)
            other = hashlib.sha256(b"other").hexdigest()
            retns = await collect(prox.flows(other, upload=iden))
            assert retns[0]["mesg"] == f"The uploaded capture has the SHA-256 {sha}, not {other}."
            assert iden not in svc.uploads

            # Key logs are uploads too, and can't be used as captures (or the other way around).
            klog = await prox.upload(b"CLIENT_RANDOM 00 00\n", kind="keylog")
            retns = await collect(prox.flows(sha, upload=klog))
            assert retns[0]["mesg"] == f"Unknown upload: {klog}"
            iden = await prox.upload(data)
            retns = await collect(prox.flows(sha, upload=iden, keyloguploads=[klog], tshark=False))
            assert retns[0]["status"] and retns[0]["data"]["summary"]["keylogs"] == 1

            retn = await prox.call("uploadStart", kind="nope")
            assert not retn["status"] and "Invalid upload kind 'nope'" in retn["mesg"]
            retn = await prox.call("uploadChunk", "nope", b"x")
            assert retn["mesg"] == "Unknown upload: nope"

            # Over the size limit.
            svc.conf["pcap:maxsize"] = 10
            iden = (await prox.call("uploadStart"))["data"]
            retn = await prox.call("uploadChunk", iden, b"x" * 11)
            assert retn["mesg"] == "The capture is larger than the service's max size of 10 bytes."
            assert iden not in svc.uploads
            svc.conf["pcap:maxsize"] = 1 << 30

            # Cancelled and idle uploads are removed (with their files).
            iden = await prox.upload(b"abc")
            path = svc.uploads[iden]["path"]
            assert (await prox.call("uploadCancel", iden))["data"] is True
            assert (await prox.call("uploadCancel", iden))["data"] is False
            assert not pathlib.Path(path).exists()
            iden = await prox.upload(b"abc")
            # An upload a queued analysis claimed isn't pruned, however long it waits.
            svc.uploads[iden]["busy"] = True
            assert svc._pruneUploads(idle=-1) == []
            svc.uploads[iden]["busy"] = False
            assert svc._pruneUploads(idle=-1) == [iden]
            assert svc.uploads == {}

            # Files are counted, not saved, without an Axon.
            retns = await collect(prox.flows(sha, upload=await prox.upload(data)))
            files = retns[0]["data"]["summary"]["files"]
            assert files["count"] == 0 and "unsaved" in files

            # Only so many uploads at once.
            svc.conf["pcap:uploads"] = 2
            first = await prox.upload(b"a")
            await prox.upload(b"b")
            retn = await prox.call("uploadStart")
            assert not retn["status"] and "pcap:uploads" in retn["mesg"]
            await prox.call("uploadCancel", first)
            assert (await prox.call("uploadStart"))["status"]
            svc._pruneUploads(idle=-1)
            svc.conf["pcap:uploads"] = 16

            # Unknown options are refused.
            retns = await collect(prox.flows(sha, nope=1))
            assert retns == [{"status": False, "mesg": "Unknown options: nope", "data": None}]
            assert list(pathlib.Path(svc.tmpdir).iterdir()) == []


DATA = pathlib.Path(__file__).parent / "data"
needsTshark = needs("tshark")
NOENGINES = {"suricata:bin": "/nonexistent/suricata", "snort:bin": "/nonexistent/snort"}


class TestPcapSvcTshark(s_tests.SynTest):
    async def test_no_tshark(self):
        async with self.getTestAxon() as axon:
            _, sha = await axon.put(g.pcap(g.session()))
            conf = {
                "axon:url": axon.getLocalUrl(),
                "tshark:path": "/nonexistent/tshark",
                **NOENGINES,
            }
            async with self.getTestCoreProxSvc(PcapSvc, ssvc_conf=conf) as (_, _, svc):
                prox = SvcProx(svc)
                retns = await collect(prox.flows(sha.hex()))
                summary = retns[0]["data"]["summary"]
                assert summary["engines"]["tshark"] == {
                    "enabled": False,
                    "error": "tshark is not installed",
                }
                assert summary["engines"]["suricata"] == {
                    "enabled": False,
                    "error": "Suricata is not installed",
                }
                assert summary["engines"]["snort"] == {
                    "enabled": False,
                    "error": "Snort is not installed",
                }
                assert summary["files"] == {"count": 0, "skipped": 0, "uploaded": 0}
                assert summary["hits"] == 0
                # Flows still have every key, just empty.
                flow = retns[1]["data"]["flow"]
                assert flow["src"]["txfiles"] == () and flow["hits"] == ()
                assert flow["community_id"].startswith("1:")

                retns = await collect(prox.flows(sha.hex(), tshark=False, suricata=False))
                engines = retns[0]["data"]["summary"]["engines"]
                assert engines["tshark"]["error"] is None
                assert engines["suricata"]["error"] is None

    async def test_tshark_fails(self):
        async with self.getTestAxon() as axon:
            _, sha = await axon.put(g.pcap(g.session()))
            conf = {"axon:url": axon.getLocalUrl(), **NOENGINES}
            async with self.getTestCoreProxSvc(PcapSvc, ssvc_conf=conf) as (_, _, svc):

                async def broken(path, **kwargs):
                    raise p_tshark.TsharkError("boom")

                svc.tshark.path = "/bin/true"
                svc.tshark.frames = broken
                retns = await collect(SvcProx(svc).flows(sha.hex()))
                summary = retns[0]["data"]["summary"]
                tsinfo = summary["engines"]["tshark"]
                assert tsinfo["enabled"] and tsinfo["error"] == "boom"
                assert len(retns) == 5

    @needsTshark
    async def test_files(self):
        async with self.getTestAxon() as axon:
            _, sha = await axon.put((DATA / "http.pcapng").read_bytes())
            conf = {"axon:url": axon.getLocalUrl(), **NOENGINES}
            async with self.getTestCoreProxSvc(PcapSvc, ssvc_conf=conf) as (_, _, svc):
                prox = SvcProx(svc)
                download = hashlib.sha256(bytes(range(256)) * 64).digest()
                assert not await axon.has(download)

                retns = await collect(prox.flows(sha.hex(), files=False))
                assert retns[0]["data"]["summary"]["files"] is None
                assert not await axon.has(download)

                retns = await collect(prox.flows(sha.hex()))
                summary = retns[0]["data"]["summary"]
                tsinfo = summary["engines"]["tshark"]
                assert tsinfo["enabled"] and tsinfo["error"] is None
                assert tsinfo["version"].startswith("TShark")
                assert summary["files"] == {"count": 3, "skipped": 0, "uploaded": 3}
                assert await axon.has(download)
                assert b"".join([b async for b in axon.get(download)]) == bytes(range(256)) * 64

                # Files already in the Axon aren't uploaded again.
                retns = await collect(prox.flows(sha.hex()))
                assert retns[0]["data"]["summary"]["files"]["uploaded"] == 0

                # Only the 6 byte response fits.
                svc.conf["pcap:files:maxsize"] = 100
                retns = await collect(prox.flows(sha.hex()))
                assert retns[0]["data"]["summary"]["files"] == {
                    "count": 1,
                    "skipped": 2,
                    "uploaded": 0,
                }

                svc.conf["tshark:enabled"] = False
                retns = await collect(prox.flows(sha.hex()))
                assert not retns[0]["data"]["summary"]["engines"]["tshark"]["enabled"]
                retns = await collect(prox.flows(sha.hex(), tshark=True))
                assert retns[0]["data"]["summary"]["engines"]["tshark"]["enabled"]

    @needsTshark
    async def test_files_unsaved(self):
        # Without an Axon, the files that would have been saved are counted.
        data = (DATA / "http.pcapng").read_bytes()
        sha = hashlib.sha256(data).hexdigest()
        async with self.getTestCoreProxSvc(PcapSvc, ssvc_conf=NOENGINES) as (_, _, svc):
            prox = SvcProx(svc)
            retns = await collect(prox.flows(sha, upload=await prox.upload(data, size=4096)))
            summary = retns[0]["data"]["summary"]
            assert summary["files"] == {"count": 0, "skipped": 0, "unsaved": 3}
            flows = [r["data"]["flow"] for r in retns[1:]]
            assert not any(f["src"]["txfiles"] or f["dst"]["txfiles"] for f in flows)


class TestPcapSvcOptions(s_tests.SynTest):
    async def test_conf_minimums(self):
        # Negative timeouts, intervals, and sizes (and a zero feed timeout or max size) are
        # refused at startup.
        bad = {
            "pcap:feeds:interval": -1,
            "pcap:feeds:timeout": 0,
            "pcap:feeds:maxsize": 0,
            "suricata:timeout": -1,
            "snort:timeout": -1,
        }
        for name, valu in bad.items():
            with self.raises(s_exc.BadConfValu):
                async with self.getTestCell(PcapSvc, conf={**NOENGINES, name: valu}):
                    pass
        good = {
            "pcap:feeds:interval": 0,
            "pcap:feeds:timeout": 1,
            "pcap:feeds:maxsize": 1,
            "suricata:timeout": 0,
            "snort:timeout": 0,
        }
        async with self.getTestCell(PcapSvc, conf={**NOENGINES, **good}) as svc:
            for name, valu in good.items():
                self.eq(valu, svc.conf.get(name))

    async def test_bad_suricata_set(self):
        # A suricata:set key that can't apply fails at startup, not on every run.
        with self.getTestDir() as dirn:
            base = pathlib.Path(dirn) / "suricata.yaml"
            base.write_text("stream: {memcap: 1gb}\noutputs: []\n")
            conf = {"suricata:conf": str(base), "suricata:set": {"stream.memcap.x": 1}}
            with self.raises(Exception) as cm:
                async with self.getTestCell(PcapSvc, conf=conf):
                    pass
            assert "isn't a mapping" in str(cm.exception)
            conf["suricata:set"] = {"stream.memcap": "2gb"}
            async with self.getTestCell(PcapSvc, conf=conf) as svc:
                assert svc.suricata.config(svc.tmpdir)["stream"]["memcap"] == "2gb"

    async def test_keylogs_decode(self):
        async with self.getTestAxon() as axon:
            _, sha = await axon.put(g.pcap(g.session()))
            _, keylog = await axon.put(b"CLIENT_RANDOM 00 00\n")
            conf = {
                "axon:url": axon.getLocalUrl(),
                "tshark:path": "/nonexistent/tshark",
                **NOENGINES,
            }
            async with self.getTestCoreProxSvc(PcapSvc, ssvc_conf=conf) as (_, _, svc):
                prox = SvcProx(svc)
                missing = hashlib.sha256(b"missing").hexdigest()
                for kwargs, mesg in (
                    ({"keylogs": ["nope"]}, "Invalid SHA-256: nope"),
                    ({"decode": ["-X lua_script:evil.lua"]}, "Invalid Decode As rule"),
                    ({"decode": "tcp.port==1,tls"}, "must be a list"),
                ):
                    retns = await collect(prox.flows(sha.hex(), **kwargs))
                    assert not retns[0]["status"] and mesg in retns[0]["mesg"], retns[0]["mesg"]

                # Without tshark the key logs and rules aren't used, but are still reported.
                retns = await collect(
                    prox.flows(sha.hex(), keylogs=[keylog.hex()], decode=["TCP.port==8443,tls"])
                )
                summary = retns[0]["data"]["summary"]
                assert summary["keylogs"] == 1 and summary["decode"] == ("tcp.port==8443,tls",)
                assert summary["engines"]["tshark"]["error"] == "tshark is not installed"

                # With tshark, key logs have to be in the Axon and under the size limit.
                svc.tshark.path = "/bin/true"

                async def frames(path, keylog=None, decode=(), gaps=False):
                    assert pathlib.Path(keylog).read_bytes() == b"CLIENT_RANDOM 00 00\n\n" * 2
                    assert decode == ["tcp.port==8443,tls"]
                    assert not gaps
                    return {}, {"version": "fake", "error": None}

                svc.tshark.frames = frames
                retns = await collect(
                    prox.flows(
                        sha.hex(),
                        keylogs=[keylog.hex(), keylog.hex()],
                        decode=["tcp.port==8443,tls"],
                    )
                )
                assert retns[0]["status"] and retns[0]["data"]["summary"]["keylogs"] == 2

                retns = await collect(prox.flows(sha.hex(), keylogs=[missing]))
                assert (
                    retns[0]["mesg"]
                    == f"The TLS key log file:bytes:sha256={missing} is not in the Axon."
                )
                svc.conf["tshark:keylog:maxsize"] = 5
                retns = await collect(prox.flows(sha.hex(), keylogs=[keylog.hex()]))
                assert "larger than the max size of 5 bytes" in retns[0]["mesg"]

                async with svc.getLocalProxy() as sprox:
                    retn = await sprox.checkDecodeAs(["TCP.port==22,ssh"])
                    assert retn == {"status": True, "mesg": "", "data": ("tcp.port==22,ssh",)}
                    retn = await sprox.checkDecodeAs(["bad"])
                    assert not retn["status"] and "Invalid Decode As rule" in retn["mesg"]


class TestPcapSvcInputs(s_tests.SynTest):
    """Bad captures, key logs, and options (no engine needed)."""

    async def test_bad_gzip(self):
        data = g.pcap(g.session())
        async with self.getTestCoreProxSvc(PcapSvc) as (_, _, svc):
            prox = SvcProx(svc)

            # A corrupt deflate stream raises zlib.error, which is a failed result too.
            byts = bytearray(gzip.compress(data))
            byts[10:30] = b"\xff" * 20
            sha = hashlib.sha256(bytes(byts)).hexdigest()
            retns = await collect(
                prox.flows(sha, upload=await prox.upload(bytes(byts)), tshark=False)
            )
            assert len(retns) == 1 and not retns[0]["status"]
            assert "Unable to decompress the capture" in retns[0]["mesg"]

            # The decompressed size is limited, not only the compressed size.
            svc.conf["pcap:maxsize:decompressed"] = 1000
            byts = gzip.compress(data + b"\0" * 100_000)
            sha = hashlib.sha256(byts).hexdigest()
            retns = await collect(
                prox.flows(sha, upload=await prox.upload(byts, size=4096), tshark=False)
            )
            assert not retns[0]["status"] and "pcap:maxsize:decompressed" in retns[0]["mesg"]
            svc.conf["pcap:maxsize:decompressed"] = 0
            retns = await collect(
                prox.flows(sha, upload=await prox.upload(byts, size=4096), tshark=False)
            )
            assert retns[0]["status"], retns[0]
            assert list(pathlib.Path(svc.tmpdir).iterdir()) == []

    async def test_gunzip(self):
        import threading

        from pcapsvc import svc as p_svc

        with self.getTestDir() as dirn:
            src, dst = pathlib.Path(dirn) / "a.gz", pathlib.Path(dirn) / "a"
            src.write_bytes(gzip.compress(b"x" * 100))
            p_svc._gunzip(str(src), str(dst), maxsize=100)
            assert dst.read_bytes() == b"x" * 100
            with self.raises(p_svc.DecompressedSizeError):
                p_svc._gunzip(str(src), str(dst), maxsize=99)
            cancel = threading.Event()
            cancel.set()
            with self.raises(p_svc.CancelledRun):
                p_svc._gunzip(str(src), str(dst), cancel=cancel)

    async def test_failed_run_drops_uploads(self):
        # A run that fails before it claims its uploads doesn't leave them behind (each one
        # counts against pcap:uploads until it's pruned).
        data = g.pcap(g.session())
        sha = hashlib.sha256(data).hexdigest()
        async with self.getTestCoreProxSvc(PcapSvc) as (core, _, svc):
            prox = SvcProx(svc)
            for bad in ({"decode": ["nope"]}, {"timeout": -1}, {"netvars": {"HOME_NET": "x"}}):
                iden = await prox.upload(data)
                klog = await prox.upload(b"CLIENT_RANDOM 00 00\n", kind="keylog")
                retns = await collect(prox.flows(sha, upload=iden, keyloguploads=[klog], **bad))
                assert not retns[0]["status"], bad
                assert iden not in svc.uploads and klog not in svc.uploads, bad
            assert svc.uploads == {}

            # Storm cancels the uploads of a failed run too.
            await core.axon.put(data)
            msgs = await core.stormlist(f"slib.pcap.flows {sha} --decode-as nope")
            self.stormIsInWarn("Unable to analyze", msgs)
            assert svc.uploads == {}

    async def test_keylog_uploads(self):
        data = g.pcap(g.session())
        sha = hashlib.sha256(data).hexdigest()
        klog = b"CLIENT_RANDOM 00 00\n"
        ksha = hashlib.sha256(klog).hexdigest()
        async with self.getTestCoreProxSvc(PcapSvc) as (_, _, svc):
            prox = SvcProx(svc)

            # A key log upload can carry the SHA-256 it must have.
            kiden = await prox.upload(klog, kind="keylog")
            retns = await collect(
                prox.flows(
                    sha,
                    upload=await prox.upload(data),
                    tshark=False,
                    keyloguploads=[{"upload": kiden, "sha256": ksha}],
                )
            )
            assert retns[0]["status"] and retns[0]["data"]["summary"]["keylogs"] == 1

            kiden = await prox.upload(klog, kind="keylog")
            other = hashlib.sha256(b"other").hexdigest()
            retns = await collect(
                prox.flows(
                    sha,
                    upload=await prox.upload(data),
                    tshark=False,
                    keyloguploads=[{"upload": kiden, "sha256": other}],
                )
            )
            assert retns[0]["mesg"] == f"The uploaded keylog has the SHA-256 {ksha}, not {other}."

            retns = await collect(
                prox.flows(sha, upload=await prox.upload(data), keyloguploads=[{"nope": 1}])
            )
            assert retns[0]["mesg"].startswith("Invalid key log upload")

            # tshark:keylog:maxsize caps a run's key logs together.
            svc.conf["tshark:keylog:maxsize"] = 30
            kidens = [await prox.upload(klog, kind="keylog") for _ in range(2)]
            retns = await collect(
                prox.flows(sha, upload=await prox.upload(data), tshark=False, keyloguploads=kidens)
            )
            assert "larger, together, than the max size of 30 bytes" in retns[0]["mesg"]
            svc._pruneUploads(idle=-1)
            assert list(pathlib.Path(svc.tmpdir).iterdir()) == []

    def test_cancel(self):
        import io
        import threading

        from pcapsvc import flows as p_flows

        cancel = threading.Event()
        flows, _ = p_flows.analyze(io.BytesIO(g.pcap(g.session())), cancel=cancel)
        assert len(flows) == 4
        cancel.set()
        with self.raises(p_flows.PcapError) as cm:
            p_flows.analyze(io.BytesIO(g.pcap(g.session())), cancel=cancel)
        assert "cancelled" in cm.exception.mesg
