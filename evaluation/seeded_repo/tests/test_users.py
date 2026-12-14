from app.db.users import hash_password

TEST_PASSWORD = "not-a-real-password"


def test_hash_is_stable():
    assert hash_password(TEST_PASSWORD) == hash_password(TEST_PASSWORD)
