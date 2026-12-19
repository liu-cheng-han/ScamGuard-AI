from app.privacy_mask import mask_pii


def test_masks_phone_email_and_taiwan_id():
    text = "電話 0912-345-678，信箱 test@example.com，身分證 A123456789"
    masked = mask_pii(text)
    assert "0912-345-678" not in masked
    assert "test@example.com" not in masked
    assert "A123456789" not in masked


def test_masks_long_account_number():
    assert "123456789012" not in mask_pii("帳號 123456789012")


def test_empty_text():
    assert mask_pii("") == ""
