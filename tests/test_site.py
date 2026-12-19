"""官网后端：密钥生成接口与静态文件路径校验"""
import pytest

from pqshift.keygen import keygen
from server import static_file


@pytest.mark.parametrize("alg,pk,sig", [("mldsa65", 1952, 3309), ("lamport", 16384, 16384)])
def test_keygen_signs_and_rejects_tamper(alg, pk, sig):
    d = keygen(alg, "transfer 1 BNB")
    assert d["verified"] and d["tampered_rejected"]
    assert (d["pk_bytes"], d["sig_bytes"]) == (pk, sig)
    assert keygen(alg, "x")["seed"] != d["seed"]  # 每次随机种子


def test_keygen_rejects_unknown_alg():
    with pytest.raises(ValueError):
        keygen("rsa", "x")


@pytest.mark.parametrize("path", ["/../server.py", "/..%2fserver.py", "/vault-artifact.json/../../server.py",
                                  "/vendor/../../requirements.txt", "/nope.html"])
def test_static_blocks_outside_and_missing(path):
    assert static_file(path) is None


def test_static_serves_site():
    assert static_file("/").name == "index.html"
    assert static_file("/site.js?v=1").name == "site.js"
