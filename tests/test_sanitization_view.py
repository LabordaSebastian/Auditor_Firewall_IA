from src.sanitizer import ConfigSanitizer


def test_sanitization_view_masks_secrets_and_lists_public_and_private_ips():
    raw = (
        "enable secret MyTopSecret123\n"
        "ip address 200.45.112.18 255.255.255.248\n"
        "ip address 192.168.10.1 255.255.255.0\n"
        "permit ip host 200.45.112.18 host 192.168.10.5\n"
    )
    sanitized, lookup = ConfigSanitizer().sanitize(raw, sanitize_private=True)
    view = ConfigSanitizer.build_sanitization_view(raw, sanitized, lookup)

    assert view["total_ips_publicas"] == 1
    assert view["total_ips_privadas"] == 2
    assert view["total_ips"] == 3
    assert view["total_secretos"] == 1
    assert view["lineas_modificadas"] == 4
    assert view["diff_truncado"] is False

    # Jamás debe filtrarse el secreto en claro
    assert "MyTopSecret123" not in str(view)

    cats = {r["categoria"] for r in view["reemplazos"]}
    assert cats == {"ip_publica", "ip_privada", "secreto"}


def test_sanitization_view_truncates_large_diff():
    raw = "\n".join(f"permit ip host 10.0.{i // 200}.{(i % 200) + 1} any" for i in range(650))
    sanitized, lookup = ConfigSanitizer().sanitize(raw, sanitize_private=True)
    view = ConfigSanitizer.build_sanitization_view(raw, sanitized, lookup)
    assert view["lineas_modificadas"] == 650
    assert view["diff_truncado"] is True
    assert len(view["diff"]) == ConfigSanitizer.MAX_DIFF_LINES
