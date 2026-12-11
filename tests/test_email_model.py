"""email-v1 text model: loads, scores, and stays explainable."""
from hyper.analysis import email_model


def test_model_present_and_scores():
    assert email_model.available()
    bad = email_model.score("Dear customer, your account has been suspended. Verify your identity within 24 hours by clicking here or your account will be closed.")
    ok = email_model.score("Hi Sara, attached is the agenda for tomorrow's project meeting. Let me know if 3 pm works. Thanks, Omar")
    assert bad["p"] > 0.9 and ok["p"] < 0.2
    assert bad["terms"]


def test_short_text_is_not_judged():
    assert email_model.score("hi") is None
