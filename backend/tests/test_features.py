from app.features import extract_features, explain_features

def test_extracts_url_features_without_network():
    f = extract_features("http://192.0.2.10/login/verify")
    assert f["has_ip"] == 1
    assert f["uses_https"] == 0
    assert f["suspicious_token_count"] >= 1

def test_explanations_are_plain_language():
    reasons = explain_features("http://192.0.2.10/login")
    assert reasons
    assert all(isinstance(x, str) for x in reasons)
