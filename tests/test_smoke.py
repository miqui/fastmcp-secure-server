import fastmcp_secure_server


def test_package_imports_with_version() -> None:
    assert fastmcp_secure_server.__version__ == "0.1.0"
