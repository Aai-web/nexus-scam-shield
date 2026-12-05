"""Unit tests for LinkGuardAgent (extraction, typosquatting, official UAE domains, punycode)."""

from app.agents.link_guard import LinkGuardAgent, detect_brand_typosquat, extract_urls, is_official_uae_domain


def test_extract_urls_ignores_currency_decimals():
    text = "You paid AED 45.50 at Carrefour. Receipt at https://salik.ae/receipt"
    urls = extract_urls(text)
    assert urls == ["https://salik.ae/receipt"]


def test_official_uae_domains_are_safe():
    agent = LinkGuardAgent()
    assert is_official_uae_domain("online.emiratesnbd.com") == "Emirates NBD"
    assert is_official_uae_domain("dubaipolice.gov.ae") == "Dubai Police"
    rep = agent.analyze("Check fine on https://www.dubaipolice.gov.ae/wps/portal", allow_network=False)
    assert rep.max_risk == 0
    assert rep.findings[0].impersonated_brand == "Dubai Police"


def test_typosquat_and_homograph_detection():
    agent = LinkGuardAgent()
    assert detect_brand_typosquat("emiratesnbd-kyc.xyz") == "Emirates NBD"
    assert detect_brand_typosquat("sa1ik-pay.top") == "Salik"

    rep = agent.analyze("Pay toll at https://sa1ik-pay.top/fine", allow_network=False)
    assert rep.fired is True
    assert rep.max_risk >= 75
    assert rep.findings[0].is_homograph_or_typosquat is True
    assert rep.findings[0].impersonated_brand == "Salik"


def test_apk_link_flagged_high_risk():
    agent = LinkGuardAgent()
    rep = agent.analyze("Download police app: http://dubai-update.xyz/police-fine.apk", allow_network=False)
    assert rep.max_risk >= 85
