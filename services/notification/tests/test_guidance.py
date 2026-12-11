import os, sys
ROOT = os.path.join(os.path.dirname(__file__), "..", "..")
sys.path.insert(0, os.path.join(ROOT, "common"))
from tic import guidance as g

NGINX = {"vendor": "nginx", "product": "nginx", "version": "1.24.0", "component_type": "application", "install_path": "/usr/sbin/nginx"}
HOST = {"hostname": "web-01", "os_name": "Ubuntu", "asset_type": "server"}


def test_asset_specific_verification_and_version_compare():
    t = g.technical({"description": "HTTP/2 rapid reset", "cwes": ["CWE-400"], "labels": [], "in_kev": True}, HOST, NGINX, "1.25.3")
    cmds = "\n".join(t["verify"][0]["commands"])
    assert "nginx -v" in cmds and "dpkg --compare-versions" in cmds and "1.25.3" in cmds and "web-01" in t["verify"][0]["title"]
    assert any("http2_max_concurrent_streams" in s for m in t["mitigations"] for s in m["steps"])     # mitigazione specifica per HTTP/2
    assert any("limit_req_zone" in s for m in t["mitigations"] for s in m["steps"])                    # contromisura tecnica CWE-400
    assert t["post_patch"] and "1.25.3" in t["post_patch"][0]


def test_catalog_products_come_first_without_inventory():
    t = g.technical({"description": "x", "cwes": [], "labels": [], "products": ["akka:http_server_x", "f5:nginx", "amazon:foo"]})
    assert t["verify"][0]["title"].startswith("f5 nginx")


def test_log4j_and_network_device():
    l4 = g.technical({"description": "log4shell", "cwes": ["CWE-502"], "labels": ["RCE"]}, {"hostname": "app", "os_name": "Debian", "asset_type": "server"},
                     {"vendor": "apache", "product": "log4j", "version": "2.14.1", "component_type": "library"}, "2.17.1")
    assert "JndiLookup" in "\n".join(l4["verify"][0]["commands"]) and any("zip -q -d" in s for m in l4["mitigations"] for s in m["steps"])
    fw = g.technical({"description": "x", "cwes": ["CWE-78"], "labels": []}, {"hostname": "fw", "os_name": "PAN-OS", "asset_type": "firewall"},
                     {"vendor": "paloaltonetworks", "product": "pan-os", "version": "11.1.2", "component_type": "firmware"}, None)
    assert "show system info" in "\n".join(fw["verify"][0]["commands"])


def test_multi_target_merge_and_text():
    t = g.technical_multi({"description": "d", "cwes": ["CWE-78"], "labels": []}, [(HOST, NGINX, None), ({"hostname": "web-02", "os_name": "Ubuntu", "asset_type": "server"}, NGINX, None)])
    assert len(t["verify"]) == 2 and len({m["title"] for m in t["mitigations"]}) == len(t["mitigations"])       # mitigazioni non duplicate
    assert "Come verificare" in "\n".join(g.technical_text(t))
