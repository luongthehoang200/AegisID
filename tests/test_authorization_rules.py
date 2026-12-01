import uuid

from app.security.deps import Principal, can_access_user

ALICE, BOB = uuid.uuid4(), uuid.uuid4()


def _principal(user_id: uuid.UUID, *roles: str) -> Principal:
    return Principal(user_id=user_id, roles=roles, jti="j", expires_at=0)


def test_user_can_access_self():
    assert can_access_user(_principal(ALICE, "USER"), ALICE)


def test_user_cannot_access_someone_else():
    assert not can_access_user(_principal(ALICE, "USER"), BOB)


def test_admin_can_access_anyone():
    assert can_access_user(_principal(ALICE, "IAM_ADMIN"), BOB)


def test_no_roles_means_no_admin():
    assert not can_access_user(_principal(ALICE), BOB)
